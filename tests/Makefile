CFLAGS += -D_GNU_SOURCE -UNDEBUG -I../fuzz -I../include -I../daemon -g -O1 -Wall -Wextra -Werror

ifeq ($(SANITIZE),1)
CFLAGS += -fsanitize=address,undefined
LDFLAGS += -fsanitize=address,undefined
endif

HEADERS = ../daemon/qubesdb_internal.h ../daemon/buffer.h ../include/qubesdb.h ../fuzz/libvchan.h
SOURCES = ../daemon/buffer.c ../daemon/db-core.c ../daemon/db-cmds.c ../daemon/db-daemon.c

test: test_memory_hygiene
	./test_memory_hygiene

test_memory_hygiene: test_memory_hygiene.c $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ test_memory_hygiene.c $(LDLIBS)

clean:
	rm -f test_memory_hygiene

.PHONY: test clean
