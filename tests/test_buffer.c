/*
 * The Qubes OS Project, http://www.qubes-os.org
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
 * USA.
 *
 */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "buffer.h"
#include "libvchan.h"
#include <qubesdb.h>
#include "qubesdb_internal.h"

#ifndef BUFFER_SIZE_MAX
#define BUFFER_SIZE_MAX (64 * 1024 * 1024)
#endif

/* A vchan whose peer never reads: every write fails with EWOULDBLOCK. */
int libvchan_write(libvchan_t *c, const void *d, size_t s)
{ (void)c; (void)d; (void)s; errno = EWOULDBLOCK; return -1; }
int libvchan_recv(libvchan_t *c, void *d, size_t s)
{ (void)c; memset(d, 0, s); return (int)s; }
void libvchan_close(libvchan_t *c) { (void)c; }
int libvchan_data_ready(libvchan_t *c) { (void)c; return 0; }
int libvchan_buffer_space(libvchan_t *c) { (void)c; return 0; }

static struct buffer *buffer_with(size_t total)
{
    struct buffer *b = buffer_create();
    assert(b && total <= (size_t)INT_MAX);
    if (total > (size_t)b->buffer_size) {
        buffer_free(b);
        b = malloc(sizeof(*b));
        assert(b);
        b->buffer = malloc(total);
        assert(b->buffer);
        memset(b->buffer, 'z', total);
        b->buffer_size = b->data_count = (int)total;
        b->data_offset = 0;
    }
    return b;
}

static void test_append_rejects_wraparound(void)
{
    struct buffer *b = buffer_create();
    char hdr_72[72] = { 'A' };
    int i;
    assert(b);
    /* fake a huge state without allocating it: the checks must hold */
    free(b->buffer);
    b->buffer = NULL;
    b->buffer_size = INT_MAX - 7;
    b->data_count = INT_MAX - 47;
    assert(buffer_append(b, hdr_72, sizeof(hdr_72)) == 0);
    b->buffer_size = -1;
    b->data_count = 0;
    assert(buffer_append(b, hdr_72, 1) == 0);
    b->buffer = malloc(BUFFER_SIZE_MIN);
    assert(b->buffer && (b->buffer_size = BUFFER_SIZE_MIN));
    assert(buffer_append(b, hdr_72, -1) == 0 &&
            buffer_append(b, hdr_72, INT_MAX) == 0);
    assert(buffer_append(b, NULL, 0) == 1 &&
            buffer_append(b, hdr_72, 0) == 1);
    for (i = 0; i < 12; i++) {
        assert(buffer_append(b, hdr_72, sizeof(hdr_72)) == 1);
        buffer_substract(b, i % 3 ? 10 : 72);
    }
    buffer_substract(b, buffer_datacount(b));
    assert(buffer_datacount(b) == 0 && b->buffer_size == BUFFER_SIZE_MIN);
    buffer_free(b);
}

static void test_append_grows_and_stops_at_cap(void)
{
    char chunk[1024] = { 7 };
    struct buffer *b;
    char *data;
    int i;

    /* normal growth: data_count + size + BUFFER_SIZE_MIN */
    b = buffer_create();
    assert(b && b->buffer_size == BUFFER_SIZE_MIN);
    data = malloc(10000);
    assert(data);
    memset(data, 'g', 10000);
    assert(buffer_append(b, data, 10000) == 1);
    assert(b->buffer_size == 10000 + BUFFER_SIZE_MIN);
    assert(b->data_count == 10000 && b->data_offset == 0);
    assert(memcmp(b->buffer, data, 10000) == 0);
    free(data);
    buffer_free(b);

    /* growth near the cap clamps newsize to BUFFER_SIZE_MAX */
    b = buffer_with(BUFFER_SIZE_MAX - BUFFER_SIZE_MIN);
    assert(b->buffer_size == BUFFER_SIZE_MAX - BUFFER_SIZE_MIN);
    for (i = 0; i < BUFFER_SIZE_MIN / (int)sizeof(chunk); i++)
        assert(buffer_append(b, chunk, sizeof(chunk)) == 1);
    assert(b->buffer_size == BUFFER_SIZE_MAX);
    assert(buffer_datacount(b) == BUFFER_SIZE_MAX);
    assert(buffer_append(b, chunk, 1) == 0 &&
            buffer_append(b, chunk, sizeof(chunk)) == 0);
    buffer_substract(b, 4096);
    assert(buffer_append(b, chunk, 100) == 1);
    assert(buffer_datacount(b) == BUFFER_SIZE_MAX - 4096 + 100);
    buffer_free(b);
}

static void test_write_paths_report_full_buffer(void)
{
    struct db_daemon_data d = { 0 };
    struct client c = { 0 };
    char *chunk = calloc(1, 1024 * 1024);
    char buf[4096] = { 0 };
    int sv[2];
    assert(chunk);
    d.vchan_buffer = buffer_with(BUFFER_SIZE_MAX);
    d.vchan = (libvchan_t *)1;
    assert(write_vchan_or_client(&d, NULL, NULL, 0) == 1);
    assert(write_vchan_or_client(&d, NULL, chunk, 1) == 0);
    buffer_free(d.vchan_buffer);

    /* saturated socket, empty queue: normal buffering returns 0 */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    c.fd = sv[0];
    assert(fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0);
    while (write(sv[0], chunk, 4096) > 0)
        ;
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    assert(fcntl(sv[0], F_SETFL, 0) == 0);
    c.write_queue = buffer_create();
    assert(write_client_buffered(&c, chunk, 72) == 0);
    assert(buffer_datacount(c.write_queue) == 72);
    buffer_free(c.write_queue);
    close(sv[0]); close(sv[1]);

    /* saturated socket, full queue: 0-byte flush keeps the queue */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    c.fd = sv[0];
    assert(fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0);
    while (write(sv[0], chunk, 4096) > 0)
        ;
    assert(errno == EAGAIN || errno == EWOULDBLOCK);
    assert(fcntl(sv[0], F_SETFL, 0) == 0);
    c.write_queue = buffer_with(BUFFER_SIZE_MAX);
    assert(write_client_buffered(&c, NULL, 0) == 0);
    assert(buffer_datacount(c.write_queue) == BUFFER_SIZE_MAX);
    /* capped queue: drop the client instead of losing the frame */
    assert(write_client_buffered(&c, buf, sizeof(buf)) == -1);
    assert(buffer_datacount(c.write_queue) == 0);
    assert(write(sv[0], buf, 1) == -1 && errno == EPIPE);
    buffer_free(c.write_queue);
    close(sv[0]); close(sv[1]);
    free(chunk);
}

static void test_replicated_writes_drop_vchan(void)
{
    struct db_daemon_data d = { 0 };
    struct client c = { 0 };
    struct qdb_hdr hdr = { .path = "/x" };
    struct qdb_hdr resp;
    char payload[10] = { 'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p' };
    int sv[2];
    d.db = qubesdb_init(write_client_buffered);
    d.remote_name = "vm";
    d.vchan = (libvchan_t *)1;
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    c.fd = sv[1];
    c.can_write = 1;
    c.write_queue = buffer_create();

    /* header write fails on a full vchan_buffer */
    d.vchan_buffer = buffer_with(BUFFER_SIZE_MAX);
    hdr.type = QDB_CMD_WRITE;
    hdr.data_len = 0;
    d.remote_connected = 1;
    assert(handle_client_data(&d, &c, (char *)&hdr, sizeof(hdr)) == 1);
    assert(d.remote_connected == 0);
    assert(buffer_datacount(d.vchan_buffer) == BUFFER_SIZE_MAX);
    assert(read(sv[0], &resp, sizeof(resp)) == (ssize_t)sizeof(resp));
    assert(resp.type == QDB_RESP_OK);
    buffer_free(d.vchan_buffer);

    /* header fits, payload write fails on a nearly full vchan_buffer */
    d.vchan_buffer = buffer_with(BUFFER_SIZE_MAX - sizeof(hdr));
    d.remote_connected = 1;
    hdr.type = QDB_CMD_WRITE;
    hdr.data_len = sizeof(payload);
    assert(write(sv[0], payload, sizeof(payload)) ==
            (ssize_t)sizeof(payload));
    assert(handle_client_data(&d, &c, (char *)&hdr, sizeof(hdr)) == 1);
    assert(d.remote_connected == 0);
    assert(buffer_datacount(d.vchan_buffer) == BUFFER_SIZE_MAX);
    assert(read(sv[0], &resp, sizeof(resp)) == (ssize_t)sizeof(resp));
    assert(resp.type == QDB_RESP_OK);
    buffer_free(d.vchan_buffer);

    /* rm header write fails on a full vchan_buffer */
    d.vchan_buffer = buffer_with(BUFFER_SIZE_MAX);
    d.remote_connected = 1;
    hdr.type = QDB_CMD_RM;
    hdr.data_len = 0;
    assert(handle_client_data(&d, &c, (char *)&hdr, sizeof(hdr)) == 1);
    assert(d.remote_connected == 0);
    assert(buffer_datacount(d.vchan_buffer) == BUFFER_SIZE_MAX);
    assert(read(sv[0], &resp, sizeof(resp)) == (ssize_t)sizeof(resp));
    assert(resp.type == QDB_RESP_OK);

    buffer_free(d.vchan_buffer);
    buffer_free(c.write_queue);
    close(sv[0]); close(sv[1]);
    qubesdb_destroy(d.db);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    test_append_rejects_wraparound();
    test_append_grows_and_stops_at_cap();
    test_write_paths_report_full_buffer();
    test_replicated_writes_drop_vchan();
    puts("all buffer tests passed");
    return 0;
}
