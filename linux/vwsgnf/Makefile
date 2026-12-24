# SPDX-License-Identifier: MPL-2.0
# Userspace LD_PRELOAD virtual /dev/wsgnf library (AF_PACKET L2 + SG-UDP v1 L3)

CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -Werror -fPIC
LDFLAGS ?= -shared
LDLIBS  ?= -ldl -lpthread

PREFIX  ?= /usr/local
LIBDIR  ?= $(PREFIX)/lib64

TARGET  := libvwsgnf.so
SRCS    := libvwsgnf.c

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

install: $(TARGET)
	install -d "$(DESTDIR)$(LIBDIR)"
	install -m 0755 $(TARGET) "$(DESTDIR)$(LIBDIR)/$(TARGET)"

clean:
	rm -f $(TARGET) *.o *.d

.PHONY: all install clean
