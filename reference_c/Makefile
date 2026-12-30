# SPDX-License-Identifier: MIT
CC = cc
CFLAGS = -std=c99 -O2 -Wall -Wextra -Werror -Wpedantic
SANFLAGS = -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

SOURCES = pors_s1.c pors_s1_hash.c test_pors_s1_c99.c
HEADERS = pors_s1.h pors_s1_adrs.h pors_s1_hash.h pors_s1_internal.h

all: test_pors_s1_c99

test_pors_s1_c99: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

test_pors_s1_c99_sanitize: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SANFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

test: test_pors_s1_c99
	./test_pors_s1_c99

sanitize: test_pors_s1_c99_sanitize
	./test_pors_s1_c99_sanitize

bench: test_pors_s1_c99
	./test_pors_s1_c99 --verify-bench

clean:
	rm -f test_pors_s1_c99 test_pors_s1_c99_sanitize

.PHONY: all test sanitize bench clean
