CC ?= cc
CFLAGS ?= -O2 -g -std=c11 -Wall -Wextra -Wpedantic -Werror
# libbpf ships inside the kernel tree, and which tree holds it changes whenever
# a kernel is swapped in. Searching beats naming one path, which silently stops
# resolving and leaves a stale binary that looks current.
LIBBPF_CANDIDATES := $(wildcard /usr/src/linux*/tools/bpf/bpftool/bootstrap/libbpf) \
                     $(wildcard /usr/src/linux*/tools/bpf/bpftool/libbpf)
LIBBPF ?= $(firstword $(foreach d,$(LIBBPF_CANDIDATES),$(if $(wildcard $(d)/libbpf.a),$(d),)))
ifeq ($(LIBBPF),)
$(error libbpf not found; looked for libbpf.a under /usr/src/linux*/tools/bpf/bpftool. Set LIBBPF=/path/to/libbpf.)
endif
CPPFLAGS += -Iinclude -I$(LIBBPF)/include -MMD -MP
LDFLAGS += -L$(LIBBPF) -lbpf -lelf -lz -lpthread
KDIR ?= /lib/modules/$(shell uname -r)/build
KERNEL_MAKE_FLAGS ?= LLVM=1 W=1
.DEFAULT_GOAL := all

APP_OBJECTS := src/elf.o src/reloc.o src/map.o src/symbols.o src/rw.o src/rw_kcore.o src/rw_backend.o src/rw_vuln.o src/rw_vduse.o src/rw_devmem.o src/live_probe.o src/live_profile.o src/live_bridge.o src/live_map.o src/live_command.o src/main.o

-include $(APP_OBJECTS:.o=.d)

.PHONY: all clean kernel-module kernel-module-clean

all: lmmapper

lmmapper: $(APP_OBJECTS)
	$(CC) $(CFLAGS) -o $@ $(APP_OBJECTS) $(LDFLAGS)

kernel-module:
	$(MAKE) -C module $(KERNEL_MAKE_FLAGS)

kernel-module-clean:
	$(MAKE) -C module clean

clean:
	$(RM) $(APP_OBJECTS) $(APP_OBJECTS:.o=.d) lmmapper
