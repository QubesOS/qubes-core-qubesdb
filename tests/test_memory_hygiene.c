#define _GNU_SOURCE 1
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct alloc_rec {
    void *ptr;
    size_t size;
    int active;
};

#define MAX_TRACKED 4096
static struct alloc_rec tracked[MAX_TRACKED];
static int track_enabled = 0;
static int unzeroed_frees = 0;

static void record_alloc(void *ptr, size_t size) {
    if (!track_enabled || !ptr)
        return;
    for (size_t i = 0; i < MAX_TRACKED; i++) {
        if (!tracked[i].active) {
            tracked[i].ptr = ptr;
            tracked[i].size = size;
            tracked[i].active = 1;
            return;
        }
    }
    fprintf(stderr, "MAX_TRACKED exceeded\n");
    abort();
}

static void *test_tracked_malloc(size_t size) {
    void *p = malloc(size);
    record_alloc(p, size);
    return p;
}

static void *test_tracked_calloc(size_t nmemb, size_t size) {
    void *p = calloc(nmemb, size);
    record_alloc(p, nmemb * size);
    return p;
}

__attribute__((unused))
static char *test_tracked_strdup(const char *s) {
    size_t len = strlen(s) + 1;
    char *p = malloc(len);
    if (p)
        memcpy(p, s, len);
    record_alloc(p, len);
    return p;
}

static void test_checked_free(void *ptr) {
    if (!ptr)
        return;
    if (track_enabled) {
        for (size_t i = 0; i < MAX_TRACKED; i++) {
            if (tracked[i].active && tracked[i].ptr == ptr) {
                const unsigned char *bytes = (const unsigned char *)ptr;
                for (size_t j = 0; j < tracked[i].size; j++) {
                    if (bytes[j] != 0) {
                        unzeroed_frees++;
                        break;
                    }
                }
                tracked[i].active = 0;
                break;
            }
        }
    }
    free(ptr);
}

/* Mock libvchan for unit tests */
#include "libvchan.h"

static uint8_t mock_rx_buf[8192];
static size_t mock_rx_len = 0;
static size_t mock_rx_off = 0;
static int mock_vchan_fail = 0;
static int mock_server_init_calls = 0;
static int mock_vchan_closed = 0;

int libvchan_write(libvchan_t *ctrl, const void *data, size_t size) {
    (void)ctrl;
    (void)data;
    return (int)size;
}
int libvchan_send(libvchan_t *ctrl, const void *data, size_t size) {
    (void)ctrl;
    (void)data;
    return (int)size;
}
int libvchan_read(libvchan_t *ctrl, void *data, size_t size) {
    (void)ctrl;
    if (mock_rx_len - mock_rx_off < size)
        size = mock_rx_len - mock_rx_off;
    if (size)
        memcpy(data, mock_rx_buf + mock_rx_off, size);
    mock_rx_off += size;
    return (int)size;
}
int libvchan_recv(libvchan_t *ctrl, void *data, size_t size) {
    (void)ctrl;
    if (mock_rx_len - mock_rx_off < size) {
        errno = EIO;
        return -1;
    }
    if (size)
        memcpy(data, mock_rx_buf + mock_rx_off, size);
    mock_rx_off += size;
    return (int)size;
}
int libvchan_wait(libvchan_t *ctrl) {
    (void)ctrl;
    return 0;
}
void libvchan_close(libvchan_t *ctrl) {
    (void)ctrl;
    mock_vchan_closed++;
}
EVTCHN libvchan_fd_for_select(libvchan_t *ctrl) {
    (void)ctrl;
    return -1;
}
int libvchan_is_open(libvchan_t *ctrl) {
    (void)ctrl;
    return VCHAN_CONNECTED;
}
int libvchan_data_ready(libvchan_t *ctrl) {
    (void)ctrl;
    return (int)(mock_rx_len - mock_rx_off);
}
int libvchan_buffer_space(libvchan_t *ctrl) {
    (void)ctrl;
    return 4096;
}
libvchan_t *libvchan_server_init(int domain, int port, size_t read_min, size_t write_min) {
    (void)domain;
    (void)port;
    (void)read_min;
    (void)write_min;
    mock_server_init_calls++;
    if (mock_vchan_fail)
        return NULL;
    return (libvchan_t *)1;
}
libvchan_t *libvchan_client_init(int domain, int port) {
    (void)domain;
    (void)port;
    if (mock_vchan_fail)
        return NULL;
    return (libvchan_t *)1;
}
int sd_notify(int unset_environment, const char *state) {
    (void)unset_environment;
    (void)state;
    return 0;
}

/* Redirect allocations in daemon translation units */
#define malloc(s) test_tracked_malloc(s)
#define calloc(n, s) test_tracked_calloc(n, s)
#define strdup(s) test_tracked_strdup(s)
#define free(p) test_checked_free(p)
#define main daemon_unused_main

#include "../daemon/buffer.c"
#include "../daemon/db-core.c"
#include "../daemon/db-cmds.c"
#include "../daemon/db-daemon.c"

#undef malloc
#undef calloc
#undef strdup
#undef free
#undef main

static int any_nonzero(const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    for (size_t i = 0; i < len; i++) {
        if (p[i] != 0)
            return 1;
    }
    return 0;
}

static void queue_vchan_msg(uint8_t type, const char *path, const void *payload, uint32_t len) {
    struct qdb_hdr hdr = { 0 };
    hdr.type = type;
    if (path)
        strncpy(hdr.path, path, sizeof(hdr.path) - 1);
    hdr.data_len = len;
    assert(mock_rx_len + sizeof(hdr) + len <= sizeof(mock_rx_buf));
    memcpy(mock_rx_buf + mock_rx_len, &hdr, sizeof(hdr));
    mock_rx_len += sizeof(hdr);
    if (len) {
        memcpy(mock_rx_buf + mock_rx_len, payload, len);
        mock_rx_len += len;
    }
}

int main(void) {
    int failures = 0;

    /* 1. Entry, value, watch, and db zeroization before free() */
    memset(tracked, 0, sizeof(tracked));
    unzeroed_frees = 0;
    track_enabled = 1;

    struct qubesdb *db = qubesdb_init(NULL);
    assert(db != NULL);
    if (any_nonzero(db->entries->path + 2, QDB_MAX_PATH - 2)) {
        fprintf(stderr, "FAIL: sentinel db->entries->path[2..63] uninitialized\n");
        failures++;
    }
    char secret1[] = "SECRET_RANDOM_SEED_0123456789ABCDEF";
    char secret2[] = "SECOND_GUEST_SECRET_VALUE";
    assert(qubesdb_write(db, "/qubes-random-seed", secret1, (int)strlen(secret1)) == 1);
    /* Overwrite with empty value */
    assert(qubesdb_write(db, "/qubes-random-seed", "", 0) == 1);
    assert(qubesdb_write(db, "/vm-secret-key", secret2, (int)strlen(secret2)) == 1);
    assert(qubesdb_remove(db, "/vm-secret-key") == 1);

    struct client dummy_client;
    memset(&dummy_client, 0, sizeof(dummy_client));
    assert(qubesdb_add_watch(db, "/watched-secret-path", &dummy_client) == 1);
    assert(qubesdb_add_watch(db, "/leaked-watch-on-destroy", &dummy_client) == 1);
    assert(qubesdb_remove_watch(db, "/watched-secret-path", &dummy_client) == 1);

    qubesdb_destroy(db);
    track_enabled = 0;

    if (unzeroed_frees > 0) {
        fprintf(stderr, "FAIL: %d heap allocations freed with non-zero bytes (keys/entries/watches/db)\n",
                unzeroed_frees);
        failures++;
    }
    for (size_t i = 0; i < MAX_TRACKED; i++) {
        if (tracked[i].active) {
            fprintf(stderr, "FAIL: leaked allocation of %zu bytes during db lifecycle\n",
                    tracked[i].size);
            failures++;
        }
    }

    /* 2. Buffer slack & consumed bytes scrubbing + grown buffer */
    memset(tracked, 0, sizeof(tracked));
    unzeroed_frees = 0;
    track_enabled = 1;

    struct buffer *b = buffer_create();
    assert(b != NULL);
    if (any_nonzero(b->buffer, (size_t)b->buffer_size)) {
        fprintf(stderr, "FAIL: buffer_create() left initial slack bytes unzeroed\n");
        failures++;
    }
    char bsecret[] = "BUFFERED_RANDOM_SEED_BYTES_0123456789";
    int blen = (int)strlen(bsecret);
    assert(buffer_append(b, bsecret, blen) == 1);
    buffer_substract(b, 16);
    if (any_nonzero(b->buffer, 16)) {
        fprintf(stderr, "FAIL: buffer_substract() left partially drained bytes unzeroed\n");
        failures++;
    }
    buffer_substract(b, blen - 16);
    if (any_nonzero(b->buffer, (size_t)b->buffer_size)) {
        fprintf(stderr, "FAIL: buffer_substract() left fully drained BUFFER_SIZE_MIN buffer unzeroed\n");
        failures++;
    }
    /* Zero-length append with NULL pointer (triggered by write_vchan_or_client(d, NULL, NULL, 0) on EAGAIN) */
    assert(buffer_append(b, NULL, 0) == 1);

    /* Grow beyond BUFFER_SIZE_MIN and verify trailing slack is zeroed */
    char large_payload[9000];
    memset(large_payload, 'S', sizeof(large_payload));
    assert(buffer_append(b, large_payload, (int)sizeof(large_payload)) == 1);
    assert(b->buffer_size > BUFFER_SIZE_MIN);
    if (any_nonzero(b->buffer + sizeof(large_payload),
                    (size_t)b->buffer_size - sizeof(large_payload))) {
        fprintf(stderr, "FAIL: grown buffer left trailing slack bytes unzeroed\n");
        failures++;
    }
    buffer_substract(b, (int)sizeof(large_payload));
    if (any_nonzero(b->buffer, (size_t)b->buffer_size)) {
        fprintf(stderr, "FAIL: shrunk buffer left bytes unzeroed\n");
        failures++;
    }
    buffer_free(b);
    track_enabled = 0;

    if (unzeroed_frees > 0) {
        fprintf(stderr, "FAIL: %d buffer allocations freed with non-zero bytes\n",
                unzeroed_frees);
        failures++;
    }

    /* 3. Vchan + local client command paths & client disconnect zeroization */
    memset(tracked, 0, sizeof(tracked));
    unzeroed_frees = 0;
    track_enabled = 1;

    struct db_daemon_data d;
    memset(&d, 0, sizeof(d));
    d.remote_name = "test-vm";
    d.remote_domid = 7;
    d.db = qubesdb_init(write_client_buffered);
    assert(d.db != NULL);
    mock_vchan_fail = 0;
    assert(init_vchan(&d) == 1);

    mock_rx_len = 0;
    mock_rx_off = 0;
    const char vpayload[] = "VCHAN_WRITE_PAYLOAD";
    queue_vchan_msg(QDB_CMD_WRITE, "/vchan-key", vpayload, (uint32_t)strlen(vpayload));
    queue_vchan_msg(QDB_CMD_RM, "/vchan-key", NULL, 0);
    d.multiread_requested = 1;
    queue_vchan_msg(QDB_RESP_MULTIREAD, "/sync-key", vpayload, (uint32_t)strlen(vpayload));
    queue_vchan_msg(QDB_RESP_MULTIREAD, "", NULL, 0);
    while (libvchan_data_ready(d.vchan) > 0)
        assert(handle_vchan_data(&d) == 1);
    assert(d.multiread_requested == 0);

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    assert(add_client(&d, sv[0], 1) == 1);
    /* Send malformed CMD_RM with trailing payload to exercise discard_data() */
    struct qdb_hdr bad_rm = { 0 };
    bad_rm.type = QDB_CMD_RM;
    strcpy(bad_rm.path, "/sync-key");
    bad_rm.data_len = 12;
    assert(write(sv[1], &bad_rm, sizeof(bad_rm)) == (ssize_t)sizeof(bad_rm));
    assert(write(sv[1], "DISCARD_DATA", 12) == 12);
    assert(handle_client_data(&d, d.client_list, NULL, 0) == 1);
    struct qdb_hdr resp = { 0 };
    assert(read(sv[1], &resp, sizeof(resp)) == (ssize_t)sizeof(resp));
    assert(resp.type == QDB_RESP_ERROR);
    close(sv[1]);
    assert(disconnect_client(&d, d.client_list) == 1);

    /* Simulate gntalloc exhaustion on reconnect */
    d.remote_connected = 1;
    mock_vchan_fail = 1;
    if (init_vchan(&d) != 0) {
        fprintf(stderr, "FAIL: init_vchan should return 0 when libvchan_server_init fails\n");
        failures++;
    }
    if (d.remote_connected != 0) {
        fprintf(stderr, "FAIL: init_vchan left remote_connected=%d on failure\n", d.remote_connected);
        failures++;
    }
    if (d.vchan_buffer != NULL) {
        fprintf(stderr, "FAIL: init_vchan leaked vchan_buffer on libvchan_server_init failure\n");
        failures++;
    }

    qubesdb_destroy(d.db);
    track_enabled = 0;

    if (unzeroed_frees > 0) {
        fprintf(stderr, "FAIL: %d daemon/client allocations freed with non-zero bytes\n",
                unzeroed_frees);
        failures++;
    }
    for (size_t i = 0; i < MAX_TRACKED; i++) {
        if (tracked[i].active) {
            fprintf(stderr, "FAIL: leaked allocation of %zu bytes in daemon/client test\n",
                    tracked[i].size);
            failures++;
        }
    }

    /* 4. dom0 local daemon (domid 0, name "dom0") touches neither vchan nor buffer */
    memset(&d, 0, sizeof(d));
    d.remote_name = "dom0";
    d.remote_domid = 0;
    mock_server_init_calls = 0;
    assert(init_vchan(&d) == 1);
    assert(d.vchan == NULL);
    assert(d.vchan_buffer == NULL);
    assert(mock_server_init_calls == 0);

    if (failures > 0) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", failures);
        return 1;
    }
    printf("ALL QUBESDB MEMORY HYGIENE & VCHAN TESTS PASSED\n");
    return 0;
}
