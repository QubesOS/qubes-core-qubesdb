TEST_CFLAGS = -I../include -I../daemon -I../fuzz -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
DAEMON_CFLAGS = -I../include -I../daemon -I../fuzz -g -Wall -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS += -fsanitize=address,undefined

all: test_buffer

buffer.o: ../daemon/buffer.c ../daemon/buffer.h
	$(CC) $(TEST_CFLAGS) -o $@ -c $<
db-cmds.o db-core.o: %.o: ../daemon/%.c ../daemon/buffer.h ../daemon/qubesdb_internal.h ../include/qubesdb.h
	$(CC) $(DAEMON_CFLAGS) -o $@ -c $<
test_buffer.o: test_buffer.c ../daemon/buffer.h ../daemon/qubesdb_internal.h ../include/qubesdb.h
	$(CC) $(TEST_CFLAGS) -o $@ -c $<
test_buffer: buffer.o db-cmds.o db-core.o test_buffer.o
	$(CC) $(LDFLAGS) -o $@ $^

clean:
	rm -f *.o test_buffer
