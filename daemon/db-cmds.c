#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <assert.h>
#ifdef _WIN32
#include <windows.h>
#include <strsafe.h>

#include <qubes-io.h>
#else
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <libvchan.h>

#include "buffer.h"
#include <qubesdb.h>
#include "qubesdb_internal.h"

#if defined(_MSC_VER)
#if !defined(size_t)
#define size_t SIZE_T
#endif
#if !defined(ssize_t)
#define ssize_t SSIZE_T
#endif
#endif

/** Check if given string matches path specification (i.e. have only allowed
 * characters). This function allows for '/' at the end, so if particular
 * command doesn't permit so, appropriate handle_* function should additionally
 * check for it.
 * @param path String to check
 * @return 1 if everything is OK, 0 if path is invalid
 */
static int verify_path(char *path) {
    int i;
    int path_len;

    path_len = (int)strlen(path);
    if (path_len >= QDB_MAX_PATH)
        return 0;
    for (i = 0; i < path_len; i++) {
        if (path[i] == 0)
            break;
        if (path[i] >= 'a' && path[i] <= 'z')
            continue;
        if (path[i] >= 'A' && path[i] <= 'Z')
            continue;
        if (path[i] >= '0' && path[i] <= '9')
            continue;
        switch (path[i]) {
            case '-':
                if (i)
                    break;
                /* leading dash forbidden */
                return 0;
            case '_':
            case '/':
            case '.':
            case ':':
            case '@':
                break;
            default:
                /* forbidden character in path */
                return 0;
        }
    }
    return 1;
}

/** Check if given data doesn't contains forbidden characters (currently only
 * \0).
 * @param data Data buffer.
 * @param len Data size
 * @return 1 if everything is OK, 0 if invalid data detected
 */
static int verify_data(char *data, int len) {
    int i;

    for (i = 0; i < len; i++) {
        /* forbid NULL byte */
        if (data[i] == 0)
            return 0;
    }
    return 1;
}

/** Sanitize message header.
 * @param untrusted_hdr Header to be checked
 * @param vchan Does message was received via vchan link?
 * @return 1 if OK, 0 if some invalid field value was detected
 */
static int verify_hdr(struct qdb_hdr *untrusted_hdr, int vchan) {
    size_t path_len;
    switch (untrusted_hdr->type) {
        case QDB_CMD_READ:
        case QDB_CMD_LIST:
        case QDB_CMD_WATCH:
        case QDB_CMD_UNWATCH:
            /* those messages allowed only on local daemon interface */
            if (vchan)
                return 0;
            /* fallthrough */
        case QDB_CMD_MULTIREAD:
        case QDB_CMD_WRITE:
        case QDB_CMD_RM:
            break;
        case QDB_RESP_OK:
        case QDB_RESP_ERROR:
        case QDB_RESP_MULTIREAD:
            /* those messages expected only on vchan daemon interface */
            if (vchan)
                break;
            else
                return 0;
        default:
            /* invalid command */
            return 0;
    }
    /* ensure path is null terminated */
    untrusted_hdr->path[sizeof(untrusted_hdr->path)-1] = '\0';
    if (!verify_path(untrusted_hdr->path))
        return 0;
    if (untrusted_hdr->data_len >= QDB_MAX_DATA)
        return 0;
    path_len = strlen(untrusted_hdr->path);
    memset(untrusted_hdr->path + path_len, 0,
           sizeof(untrusted_hdr->path) - path_len);
    memset(untrusted_hdr->padding, 0, sizeof(untrusted_hdr->padding));
    return 1;
}

/** Simulate non-blocking vchan write by checking available space
 * @param vchan vchan connection
 * @param buf Data to send
 * @param len Amount of data
 * @return written amount of data, or -1 on error (error code in errno)
 *
 * FIXME: this is suspectible to race condition if remote side is malicious,
 * proper solution require exposing blocking flag on libvchan API.
 */
static int vchan_write_nonblock(libvchan_t *vchan, char *buf, size_t size) {
    size_t avail = libvchan_buffer_space(vchan);
    if (avail < size)
        size = avail;
    int ret = libvchan_write(vchan, buf, size);
    if (ret == 0) {
        ret = -1;
        errno = EWOULDBLOCK;
    }
    return ret;
}

/* write to either client given by fd parameter or vchan if
 * fd == NULL
 * writes could be buffered for vchan, or if client FD is set to non-blocking
 * mode
 */
int write_vchan_or_client(struct db_daemon_data *d, struct client *c,
        char *data, int data_len) {
    int ret, count;
    struct buffer *write_queue = NULL;
    int buf_datacount;

    if (c == NULL) {
        /* vchan */
        if (!d->vchan)
            /* if vchan not connected, just do nothing */
            return 1;
        write_queue = d->vchan_buffer;
    } else {
#ifndef _WIN32
        write_queue = c->write_queue;
#endif
    }

#ifdef _WIN32
    if (c) {
        DWORD status = QpsWrite(d->pipe_server, c->id, data, data_len);
        if (status != ERROR_SUCCESS)
            return 0;
        return 1;
    }
#endif

    /* now it's either vchan, or local client on Linux */
    while ((buf_datacount = buffer_datacount(write_queue))) {
#ifndef _WIN32
        if (c)
            ret = write(c->fd, buffer_data(write_queue), buf_datacount);
        else
#endif
            ret = vchan_write_nonblock(d->vchan, buffer_data(write_queue), buf_datacount);
        if (ret < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                /* receiver doesn't have space for more data,
                 * buffer actual requested data and exit */
                return buffer_append(write_queue, data, data_len);
            }
            perror("vchan/client write");
            return 0;
        }
        buffer_substract(write_queue, ret);
    }

    count = 0;
    while (count < data_len) {
#ifndef _WIN32
        if (c)
            ret = write(c->fd, data+count, data_len-count);
        else
#endif
            ret = vchan_write_nonblock(d->vchan, data+count, data_len-count);
        if (ret < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                /* receiver doesn't have space for more data,
                 * buffer remaining requested data and exit */
                return buffer_append(write_queue, data+count, data_len-count);
            }
            perror("vchan/client write");
            return 0;
        }
        count += ret;
    }
    return 1;
}

static int read_vchan_or_client(struct db_daemon_data *d, struct client *c,
        char *data, int data_len) {
#ifndef _WIN32
    int ret, count;
#endif

    if (data_len == 0)
        /* nothing to do */
        return 1;

    if (c == NULL) {
        /* vchan */
        if (!d->vchan)
            /* if vchan not connected, return error */
            return 0;
        if (libvchan_recv(d->vchan, data, data_len) < 0) {
            perror("closing vchan. vchan read");
            libvchan_close(d->vchan);
            d->vchan = NULL;
            return 0;
        }
        return 1;
    } else {
#ifndef _WIN32
        count = 0;
        while (count < data_len) {
            ret = read(c->fd, data + count, data_len - count);
            if (ret < 0) {
                if (errno == ECONNRESET)
                    return 0;
                perror("client read");
                return 0;
            }
            /* EOF */
            if (ret == 0)
                return 0;
            count += ret;
        }
#else // !_WIN32
        DWORD status = QpsRead(d->pipe_server, c->id, data, data_len);
        if (status != ERROR_SUCCESS)
            return 0;
#endif
        return 1;
    }
}

/** Discard specified amount of data on given communication channel
 * @param d Daemon global data
 * @param fd From which client discard data. NULL means vchan.
 * @param amount Size of data to discard in bytes.
 * @return 1 on success, 0 on failure
     */
static int discard_data(struct db_daemon_data *d, struct client *client, int amount) {
    char buf[256];
    int data_to_read;

    while (amount) {
        data_to_read = amount < sizeof(buf) ? amount : sizeof(buf);
        if (!read_vchan_or_client(d, client, buf, data_to_read))
            return 0;
        amount -= data_to_read;
    }
    return 1;
}

/** Discard 'data' part of message and send QDB_RESP_ERROR. To be used when
 * invalid header detected.
 * @param d Daemon global data
 * @param client Client connection (NULL means vchan)
 * @param hdr Original header received from client. hdr->data_len bytes will be
 * discarded. WARNING: This struct will be modified to send response.
 * @return 1 on success, 0 on failure (recovery failed and client should be
 * disconnected).
 */
static int discard_data_and_send_error(struct db_daemon_data *d, struct client *client,
        struct qdb_hdr *hdr) {
    if (discard_data(d, client, hdr->data_len)) {
        size_t path_len;
        hdr->path[sizeof(hdr->path) - 1] = '\0';
        path_len = strlen(hdr->path);
        hdr->type = QDB_RESP_ERROR;
        memset(hdr->path + path_len, 0, sizeof(hdr->path) - path_len);
        memset(hdr->padding, 0, sizeof(hdr->padding));
        hdr->data_len = 0;
        if (write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
            return 1;
    }
    return 0;
}

#ifndef _WIN32
/** Send data to a client, but in non-blocking way - if write would block,
 * buffer the data instead
 * @param client Client connection
 * @param buf Data to send
 * @param len Amount of data
 * @return 1 when everything was sent, 0 when some data was buffered, -1 on
 *         error (the connection must be dropped)
 */
int write_client_buffered(struct client *client, char *buf, size_t size) {
    int ret, buf_datacount, written;

    assert(client);

    if (fcntl(client->fd, F_SETFL, O_NONBLOCK) < 0) {
        perror("fcntl");
        return -1;
    }
    while ((buf_datacount = buffer_datacount(client->write_queue))) {
        ret = write(client->fd, buffer_data(client->write_queue), buf_datacount);
        if (ret < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (!buffer_append(client->write_queue, buf, size)) {
                    /* cannot keep the response queued; make the main loop
                     * drop the client so a partial frame is never resumed */
                    buffer_substract(client->write_queue, buf_datacount);
                    shutdown(client->fd, SHUT_RDWR);
                    ret = -1;
                } else {
                    ret = 0;
                }
                goto out;
            } else {
                /* discard the data, then probably close socket */
                buffer_substract(client->write_queue, buf_datacount);
                ret = -1;
                goto out;
            }
            break;
        }
        buffer_substract(client->write_queue, ret);
    }

    written = 0;
    while (written < size) {
        ret = write(client->fd, buf+written, size-written);
        if (ret < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (!buffer_append(client->write_queue, buf+written,
                            size-written)) {
                    shutdown(client->fd, SHUT_RDWR);
                    ret = -1;
                } else {
                    ret = 0;
                }
                goto out;
            } else {
                perror("client write");
                ret = -1;
                goto out;
            }
        }
        written += ret;
    }
    ret = 1;
out:
    if (fcntl(client->fd, F_SETFL, 0) < 0) {
        perror("fcntl");
        return -1;
    }
    return ret;
}
#else // !_WIN32
int send_watch_notify(struct client *c, char *buf, size_t len, PIPE_SERVER ps)
{
    DWORD status = QpsWrite(ps, c->id, buf, (DWORD)len);
    if (status != ERROR_SUCCESS)
        return 0;
    return 1;
}
#endif

/** Schedule a vchan reconnect after a failed replicated write so the peer
 * reconnects and re-synchronizes instead of reading a misframed stream.
 * The mainloop owns d->vchan and performs the reconnect.
 * @param d Daemon global data
 */
static void mark_vchan_reconnect(struct db_daemon_data *d) {
    fprintf(stderr, "vchan write failed, reconnecting\n");
    d->remote_connected = 0;
    d->vchan_reconnect = 1;
}

/** Handle 'write' command. Modify the database and send notification to other
 * vchan side (if command received from local client). After modification (and
 * sending response+notification) appropriate watches are fired.
 * This command is valid on both client socket and vchan, so input data must be
 * handled with special care.
 * @param d Daemon global data
 * @param client Client connection (NULL means vchan)
 * @param hdr Original header received from client.
 *        WARNING: This struct will be modified to send response.
 * @return 1 on success (message handled and responded, even if response is
 *           error message), 0 if fatal error occured and client should be
 *           disconnected.
 */
static int handle_write(struct db_daemon_data *d, struct client *client,
        struct qdb_hdr *hdr) {
    char untrusted_data[QDB_MAX_DATA];
    char *data;

#ifndef _WIN32
    if (client != NULL && !client->can_write) {
        fprintf(stderr, "write attempted by read-only client\n");
        return discard_data_and_send_error(d, client, hdr);
    }
#endif

    if (!read_vchan_or_client(d, client, untrusted_data, hdr->data_len)) {
        return 0;
    }

    if (!verify_data(untrusted_data, hdr->data_len)) {
        fprintf(stderr, "invalid data received from peer\n");
        /* recovery path */
        hdr->data_len = 0; // data already received
        return discard_data_and_send_error(d, client, hdr);
    }
    data = untrusted_data;

    if (!qubesdb_write(d->db, hdr->path, data, hdr->data_len)) {
        fprintf(stderr, "failed to write path %s\n", hdr->path);
        hdr->type = QDB_RESP_ERROR;
        hdr->data_len = 0;
        write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr));
        return 0;
    } else {
        if (client != NULL && d->remote_connected) {
            /* if write was from local client, duplicate it through vchan */
            if (!write_vchan_or_client(d, NULL,
                        (char*)hdr, sizeof(*hdr)) ||
                    !write_vchan_or_client(d, NULL,
                        data, hdr->data_len))
                mark_vchan_reconnect(d);
        }
        hdr->type = QDB_RESP_OK;
        hdr->data_len = 0;
        if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
            return 0;
        qubesdb_fire_watches(d->db, hdr->path);
        return 1;
    }
}

/** Handle 'rm' command. Modify the database and send notification to other
 * vchan side (if command received from local client). After modification (and
 * sending response+notification) appropriate watches are fired.
 * This command is valid on both client socket and vchan, so input data must be
 * handled with special care.
 * @param d Daemon global data
 * @param client Client connection (NULL means vchan)
 * @param hdr Original header received from client.
 *        WARNING: This struct will be modified to send response.
 * @return 1 on success (message handled and responded, even if response is
 *           error message), 0 if fatal error occured and client should be
 *           disconnected.
 */
/* this command is valid on both client socket and vchan */
static int handle_rm(struct db_daemon_data *d, struct client *client,
        struct qdb_hdr *hdr) {
#ifndef _WIN32
    if (client != NULL && !client->can_write) {
        fprintf(stderr, "write attempted by read-only client\n");
        return discard_data_and_send_error(d, client, hdr);
    }
#endif

    if (hdr->data_len > 0) {
        fprintf(stderr, "CMD_RM shouldn't have data field\n");
        /* recovery path */
        return discard_data_and_send_error(d, client, hdr);
    }

    if (!qubesdb_remove(d->db, hdr->path)) {
        /* A replicated removal may arrive after a local removal of the
         * same key. Both sides already agree on the resulting state. */
        hdr->type = client ? QDB_RESP_ERROR_NOENT : QDB_RESP_OK;
        hdr->data_len = 0;
        if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
            return 0;
    } else {
        if (client != NULL && d->remote_connected) {
            /* if rm was from local client, duplicate it through vchan */
            if (!write_vchan_or_client(d, NULL,
                        (char*)hdr, sizeof(*hdr)))
                mark_vchan_reconnect(d);
        }
        hdr->type = QDB_RESP_OK;
        hdr->data_len = 0;
        if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
            return 0;
        qubesdb_fire_watches(d->db, hdr->path);
    }
    return 1;
}

/** Handle 'read' command.
 * This command is only valid local socket.
 * @param d Daemon global data
 * @param client Client connection (NULL means vchan)
 * @param hdr Original header received from client.
 *        WARNING: This struct will be modified to send response.
 * @return 1 on success (message handled and responded, even if response is
 *           error message), 0 if fatal error occured and client should be
 *           disconnected.
 */
static int handle_read(struct db_daemon_data *d, struct client *client,
        struct qdb_hdr *hdr) {
    struct qubesdb_entry *db_entry;

    if (hdr->data_len > 0) {
        fprintf(stderr, "CMD_READ shouldn't have data field\n");
        return 0;
    }

    db_entry = qubesdb_search(d->db, hdr->path, 1);
    if (!db_entry) {
        hdr->type = QDB_RESP_ERROR_NOENT;
        hdr->data_len = 0;
        if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
            return 0;
    } else {
        hdr->type = QDB_RESP_READ;
        hdr->data_len = db_entry->value_len;
        if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
            return 0;
        if (!write_vchan_or_client(d, client,
                    db_entry->value, hdr->data_len))
            return 0;
    }
    return 1;
}

/** Handle 'multiread' command. Send all matching entries. This command is used
 * for initial database synchronization by VM client part.
 * vchan side (if command received from local client).
 * This command is valid on both client socket and vchan, so input data must be
 * handled with special care.
 * @param d Daemon global data
 * @param client Client connection (NULL means vchan)
 * @param hdr Original header received from client.
 *        WARNING: This struct will be modified to send response.
 * @return 1 on success (message handled and responded, even if response is
 *           error message), 0 if fatal error occured and client should be
 *           disconnected.
 */
static int handle_multiread(struct db_daemon_data *d, struct client *client,
        struct qdb_hdr *hdr) {
    struct qubesdb_entry *db_entry;
    char search_path[QDB_MAX_PATH];
    int search_path_len;

    if (hdr->data_len > 0) {
        fprintf(stderr, "CMD_MULTIREAD shouldn't have data field\n");
        /* recovery path */
        return discard_data_and_send_error(d, client, hdr);
    }

#ifndef _WIN32
    strncpy(search_path, hdr->path, QDB_MAX_PATH);
#else
    StringCbCopyA(search_path, sizeof(search_path), hdr->path);
#endif
    search_path_len = (int)strlen(search_path);

    hdr->type = QDB_RESP_MULTIREAD;

    if (search_path_len) {
        db_entry = qubesdb_search(d->db, search_path, 0);
    } else {
        /* if full database requested, dump in reverser order so insertion-sort
         * on the other side will be more efficient */
        db_entry = d->db->entries->prev;
    }
    while (db_entry != d->db->entries &&
             strncmp(db_entry->path, search_path, search_path_len) == 0) {
#ifndef _WIN32
        strncpy(hdr->path, db_entry->path, sizeof(hdr->path));
#else
        memset(hdr->path, 0, sizeof(hdr->path));
        StringCbCopyA(hdr->path, sizeof(hdr->path), db_entry->path);
#endif
        hdr->data_len = db_entry->value_len;
        if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
            return 0;
        if (!write_vchan_or_client(d, client,
                    db_entry->value, hdr->data_len))
            return 0;
        if (search_path_len)
            db_entry = db_entry->next;
        else
            db_entry = db_entry->prev;
    }
    /* end of data */
    hdr->data_len = 0;
    memset(hdr->path, 0, sizeof(hdr->path));
    if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
        return 0;
    return 1;
}

/** Handle 'list' command. Send list of paths matching given prefix.
 * This command is only valid local socket.
 * @param d Daemon global data
 * @param client Client connection (NULL means vchan)
 * @param hdr Original header received from client.
 *        WARNING: This struct will be modified to send response.
 * @return 1 on success (message handled and responded, even if response is
 *           error message), 0 if fatal error occured and client should be
 *           disconnected.
 */
static int handle_list(struct db_daemon_data *d, struct client *client,
        struct qdb_hdr *hdr) {
    struct qubesdb_entry *db_entry;
    char search_path[QDB_MAX_PATH];
    int search_path_len;

    if (hdr->data_len > 0) {
        fprintf(stderr, "CMD_LIST shouldn't have data field\n");
        /* recovery path */
        return discard_data_and_send_error(d, client, hdr);
    }

#ifndef _WIN32
    strncpy(search_path, hdr->path, QDB_MAX_PATH);
#else
    StringCbCopyA(search_path, sizeof(search_path), hdr->path);
#endif
    search_path_len = (int)strlen(search_path);

    hdr->type = QDB_RESP_LIST;

    db_entry = qubesdb_search(d->db, search_path, 0);
    while (db_entry != d->db->entries &&
             strncmp(db_entry->path, search_path, search_path_len) == 0) {
#ifndef _WIN32
        strncpy(hdr->path, db_entry->path, sizeof(hdr->path));
#else
        memset(hdr->path, 0, sizeof(hdr->path));
        StringCbCopyA(hdr->path, sizeof(hdr->path), db_entry->path);
#endif
        hdr->data_len = 0;
        if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
            return 0;
        db_entry = db_entry->next;
    }
    /* end of data */
    hdr->data_len = 0;
    memset(hdr->path, 0, sizeof(hdr->path));
    if (!write_vchan_or_client(d, client, (char*)hdr, sizeof(*hdr)))
        return 0;
    return 1;
}

/** Handle single response to 'multiread' command. This incoming message is
 * valid only on vchan and is used only for initial database synchronization.
 * Modify the database but do not send any notigications nor fire watches.
 * @param d Daemon global data
 * @param client Client connection (NULL means vchan)
 * @param hdr Original header received from client.
 * @return 1 on success, 0 if fatal error occured and client should be
 *           disconnected.
 */
static int handle_vchan_multiread_resp(struct db_daemon_data *d, struct qdb_hdr *hdr) {
    char data[QDB_MAX_DATA];

    if (hdr->data_len && libvchan_recv(d->vchan, data, hdr->data_len) < 0) {
        perror("vchan read");
        return 0;
    }

    if (hdr->path[0] == '\0') {
        /* empty path - end of data */
        d->multiread_requested = 0;
        return 1;
    }

    if (!verify_data(data, hdr->data_len)) {
        fprintf(stderr, "invalid data received from peer\n");
        return 0;
    }

    if (!qubesdb_write(d->db, hdr->path, data, hdr->data_len)) {
        fprintf(stderr, "failed to insert entry\n");
        return 0;
    }
    qubesdb_fire_watches(d->db, hdr->path);
    return 1;
}

/** Handle new vchan command. This functions is called every time when any new
 * vchan command is detected (but not yet read). It receives data from other
 * vchan peer, carefully verify its contents and call appropriate handle
 * function. On error, the VM daemon exits and the dom0 daemon drops the
 * vchan connection.
 * @param d Daemon global data
 * @return 1 on success (message handled and responded), 0 if error
 *           occured and client should be disconnected, 2 if message not yet
 *           handled (waiting for more data)
 */
int handle_vchan_data(struct db_daemon_data *d) {
    struct qdb_hdr untrusted_hdr;
    struct qdb_hdr hdr;

    if (d->vchan_pending_hdr.type == QDB_INVALID_CMD) {
        /* no previous header, retrieve it */
        if (libvchan_data_ready(d->vchan) < sizeof(untrusted_hdr)) {
            /* not enough data in vchan, wait for more */
            return 2;
        }
        if (libvchan_recv(d->vchan, &untrusted_hdr, sizeof(untrusted_hdr)) < 0) {
            perror("vchan read");
            return 0;
        }
        if (!verify_hdr(&untrusted_hdr, 1)) {
            fprintf(stderr, "invalid message received from peer\n");
            return 0;
        }
        hdr = untrusted_hdr;
    } else {
        hdr = d->vchan_pending_hdr;
        d->vchan_pending_hdr.type = QDB_INVALID_CMD;
    }

    /* This check is correct only because the whole message (up to
     * QDB_MAX_DATA) can fit into a vchan buffer. Otherwise it could cause a
     * deadlock. */
    if (libvchan_data_ready(d->vchan) < (int)hdr.data_len) {
        /* save the header, but process the message when the rest is available */
        d->vchan_pending_hdr = hdr;
        return 2;
    }

    switch (hdr.type) {
        case QDB_CMD_WRITE:
            if (!handle_write(d, NULL, &hdr))
                return 0;
            break;
        case QDB_CMD_MULTIREAD:
            if (d->remote_connected) {
                fprintf(stderr, "received spurious QDB_CMD_MULTIREAD on vchan: "
                                "only one after connection allowed\n");
                discard_data_and_send_error(d, NULL, &hdr);
                return 0;
            }
            if (!handle_multiread(d, NULL, &hdr))
                return 0;
            /* remote have synchronized database, send furher updates */
            d->remote_connected = 1;
            break;

        case QDB_CMD_RM:
            if (!handle_rm(d, NULL, &hdr))
                return 0;
            break;

        case QDB_RESP_OK:
            break;
        case QDB_RESP_ERROR:
            fprintf(stderr, "received error from peer\n");
            if (hdr.data_len) {
                fprintf(stderr, "FATAL: error packet contains some unexpected data\n");
                return 0;
            }
            break;
        case QDB_RESP_MULTIREAD:
            if (d->multiread_requested) {
                if (!handle_vchan_multiread_resp(d, &hdr))
                    return 0;
            } else {
                fprintf(stderr, "spurious MULTIREAD response\n");
                return 0;
            }
            break;
        default:
            fprintf(stderr, "unexpected command from peer: %d\n", hdr.type);
            return 0;
    }
    return 1;
}

/** Handle data from client; if some data already received by caller, pass it
 * via data+data_len parameters.
 * @param d Daemon global data
 * @param client Client socket from which handle command
 * @param data Data buffer already received from client. Must be no more than
 *             sizeof(struct qdb_hdr). May be NULL when data_len is zero.
 * @param data_len Size of filled buffer in 'data'
 * @return 1 on success (message handled and responded, even if response is
 *           error message), 0 if fatal error occured and client should be
 *           disconnected.
 */
int handle_client_data(struct db_daemon_data *d, struct client *client,
        char *data, int data_len) {
    struct qdb_hdr hdr;
    int ret = 1;

    if (data_len > sizeof(hdr)) {
        fprintf(stderr, "BUG(handle_client_data): caller passed more data than "
                "header size, cannot continue\n");
        exit(1);
    }
    if (data_len)
        memcpy(&hdr, data, data_len);
    if (!read_vchan_or_client(d, client,
                    ((char*)&hdr)+data_len, sizeof(hdr)-data_len)) {
        return 0;
    }

    if (!verify_hdr(&hdr, 0)) {
        fprintf(stderr, "invalid message received from client "
#ifndef _WIN32
                CLIENT_SOCKET_FORMAT "\n", client->fd);
#else
                CLIENT_SOCKET_FORMAT "\n", client->id);
#endif
        /* recovery path */
        return discard_data_and_send_error(d, client, &hdr);
    }

    switch (hdr.type) {
        case QDB_CMD_READ:
            ret = handle_read(d, client, &hdr);
            break;

        case QDB_CMD_WRITE:
            ret = handle_write(d, client, &hdr);
            break;

        case QDB_CMD_MULTIREAD:
            ret = handle_multiread(d, client, &hdr);
            break;

        case QDB_CMD_LIST:
            ret = handle_list(d, client, &hdr);
            break;

        case QDB_CMD_RM:
            ret = handle_rm(d, client, &hdr);
            break;

        case QDB_CMD_WATCH:
            ret = qubesdb_add_watch(d->db, hdr.path, client);
            hdr.type = ret ? QDB_RESP_OK : QDB_RESP_ERROR;
            hdr.data_len = 0;
            if (!write_vchan_or_client(d, client, (char*)&hdr, sizeof(hdr)))
                ret = 0;
            break;

        case QDB_CMD_UNWATCH:
            ret = qubesdb_remove_watch(d->db, hdr.path, client);
            hdr.type = ret ? QDB_RESP_OK : QDB_RESP_ERROR_NOENT;
            hdr.data_len = 0;
            /* NOENT isn't fatal */
            ret = 1;
            if (!write_vchan_or_client(d, client, (char*)&hdr, sizeof(hdr)))
                ret = 0;
            break;

        default:
            fprintf(stderr, "unexpected command from peer: %d\n", hdr.type);
            /* recovery path */
            return discard_data_and_send_error(d, client, &hdr);
    }
    return ret;
}

int handle_client_connect(struct db_daemon_data *d, struct client *client) {
    /* currently nothing */
    return 1;
}

int handle_client_disconnect(struct db_daemon_data *d, struct client *client) {
    /* remove all watches owned by this client */
    qubesdb_remove_watch(d->db, NULL, client);
    return 1;
}

int request_full_db_sync(struct db_daemon_data *d) {
    struct qdb_hdr hdr = { 0 };

    hdr.type = QDB_CMD_MULTIREAD;

    return write_vchan_or_client(d, NULL, (char*)&hdr, sizeof(hdr));
}
