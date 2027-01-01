CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra -Wpedantic -Wformat=2 -Wshadow -Wconversion
LDFLAGS ?=

.PHONY: all clean
all: mini-docker

mini-docker: mini-docker.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

clean:
	rm -f mini-docker
