# SPDX-License-Identifier: GPL-2.0-only
# Out-of-tree Kbuild Makefile for openwsgnf.ko (Dual-mode Legacy V17.3 + Fast Path L2)

obj-m += openwsgnf.o
openwsgnf-y := openwsgnf_main.o openwsgnf_legacy.o openwsgnf_fast.o

ccflags-y := -Wall -Wextra -Werror -Wno-unused-parameter

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

check-uapi:
	clang -std=c11 -Wall -Wextra -Werror -fsyntax-only -x c openwsgnf_uapi.h
	clang++ -std=c++17 -Wall -Wextra -Werror -fsyntax-only -x c++ openwsgnf_uapi.h

.PHONY: all clean check-uapi
