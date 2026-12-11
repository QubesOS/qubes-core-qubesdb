#ifndef _QUBESDB_INTERNAL_H
#define _QUBESDB_INTERNAL_H
#include <stdint.h>

#include <libvchan.h>

#include "buffer.h"
#ifdef _WIN32
#include <log.h>
#include <pipe-server.h>
#include <qubesdb.h>
#endif

#include <assert.h>

#ifndef _WIN32
typedef int client_socket_t;
#define INVALID_CLIENT_SOCKET -1
#define SERVER_SOCKET_BACKLOG 5
#define CLIENT_SOCKET_FORMAT "%d"
#else
#define CLIENT_SOCKET_FORMAT "%lld"
#endif

#define QUBESDB_VCHAN_PORT 111

#define MAX_FILE_PATH 256
#define MAX_CLIENTS 256

struct client;

#ifndef _WIN32
typedef int (*send_watch_notify_t)(struct client *c, char *buf, size_t len);
#else
typedef int (*send_watch_notify_t)(struct client *c, char *buf, size_t len, PIPE_SERVER ps);
#endif

struct qubesdb_entry {
    struct qubesdb_entry *prev;
    struct qubesdb_entry *next;
    char path[QDB_MAX_PATH];
    char *value;
    int value_len;
    int from_vm;    /* value was written by the VM: counted in its quota */
};

struct qubesdb_watch {
    struct qubesdb_watch *next;
    char path[QDB_MAX_PATH];
    int cmp_len;
    struct client *client;
};

/* What a VM may keep stored in its dom0-side daemon. Writes by dom0's own
 * clients are not counted, so a VM cannot use up room that dom0 needs. */
#define QDB_VM_MAX_ENTRIES 16384
#define QDB_VM_MAX_VALUE_BYTES (16 * 1024 * 1024)
/* Once this many bytes are queued for a VM that does not read them, the
 * dom0-side daemon takes no new message from that VM until they are sent. */
#define QDB_VM_MAX_QUEUED (1024 * 1024)

struct qubesdb {
    struct qubesdb_entry *entries;
    struct qubesdb_watch *watches;
    send_watch_notify_t send_watch_notify;
    size_t vm_entries;          /* entries with from_vm set */
    size_t vm_value_bytes;      /* sum of their value_len */
#ifdef _WIN32
    PIPE_SERVER pipe_server; // needed to communicate with clients
#endif
};

struct client {
#ifdef _WIN32
    LONGLONG id;
#else
    struct client *next;
    client_socket_t fd;
    struct buffer *write_queue;
    int can_write;
#endif
};

struct db_daemon_data {
    int remote_domid;           /* remote domain ID for vchan connection */
    char *remote_name;          /* remote domain name in dom0 part, NULL in VM */
    libvchan_t *vchan;          /* vchan connection */
    int remote_connected;       /* if remote daemon connected and ready for
                                 * processing requests (i.e. have
                                 * synchronised database */
#ifdef _WIN32
    PIPE_SERVER pipe_server;
    SECURITY_ATTRIBUTES sa;
    HANDLE service_stop_event;
    SRWLOCK lock;
#else
    int rw_socket_fd;           /* local server socket, read and write */
    int ro_socket_fd;           /* local server socket, read-only */
    struct client *client_list; /* local clients */
    /* those two are to avoid removing not own files on termination */
    int rw_socket_ino;          /* rw socket file inode number */
    int ro_socket_ino;          /* ro socket file inode number */
    int pidfile_ino;            /* pidfile inode number */
#endif
    struct qubesdb *db;         /* database */
    int multiread_requested;    /* have requested multiread, if not - drop such
                                   responses */
    struct buffer *vchan_buffer;/* vchan write buffer */
    struct qdb_hdr vchan_pending_hdr; /* retrieved header but data not yet handled */
};

struct qubesdb *qubesdb_init(send_watch_notify_t);
void qubesdb_destroy(struct qubesdb *db);

struct qubesdb_entry *qubesdb_search(struct qubesdb *db, char *path, int exact);

/* if entry already exists, return that entry - do not duplicate */
struct qubesdb_entry *qubesdb_insert(struct qubesdb *db, char *path);

int qubesdb_write(struct qubesdb *db, char *path, char *data, int data_len,
        int from_vm);
int qubesdb_vm_quota_allows(struct qubesdb *db, char *path, int data_len);

/* if key ends with '/', remove whole directory */
/* return 1 if anything removed (and should fire watches), 0 otherwise */
int qubesdb_remove(struct qubesdb *db, char *path);

int qubesdb_add_watch(struct qubesdb *db, char *path,
        struct client *client);
int qubesdb_remove_watch(struct qubesdb *db, char *path,
        struct client *client);
int qubesdb_fire_watches(struct qubesdb *db, char *path);

int handle_vchan_data(struct db_daemon_data *d);
int handle_client_data(struct db_daemon_data *d, struct client *client,
                char *data, int data_len);
int handle_client_connect(struct db_daemon_data *d, struct client *client);
int handle_client_disconnect(struct db_daemon_data *d, struct client *client);
int write_vchan_or_client(struct db_daemon_data *d, struct client *c,
        char *data, int data_len);
#ifndef _WIN32
int write_client_buffered(struct client *client, char *buf, size_t len);
#else
int send_watch_notify(struct client *c, char *buf, size_t len, PIPE_SERVER ps);
#endif

int request_full_db_sync(struct db_daemon_data *d);

#endif /* _QUBESDB_INTERNAL_H */
