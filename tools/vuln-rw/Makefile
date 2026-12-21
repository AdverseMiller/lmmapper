KDIR ?= /lib/modules/$(shell uname -r)/build
BTOOL := $(KDIR)/tools/bpf/bpftool/bpftool
LIBBPF := $(KDIR)/tools/bpf/bpftool/bootstrap/libbpf

all: probe.bpf.o loader strread winrw.bpf.o winrw

vmlinux.h: $(BTOOL)
	$(BTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BTOOL):
	$(MAKE) -C $(KDIR) tools/bpf/bpftool

probe.bpf.o: probe.bpf.c vmlinux.h
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -w -c $< -o $@

winrw.bpf.o: winrw.bpf.c vmlinux.h
	clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -w -c $< -o $@

loader strread winrw: %: %.c vmlinux.h
	gcc -O2 -g -o $@ $< -I$(LIBBPF)/include -L$(LIBBPF) -lbpf -lelf -lz -lpthread

clean:
	$(RM) probe.bpf.o loader strread winrw.bpf.o winrw vmlinux.h
