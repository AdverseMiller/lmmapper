/* Driver for winrw.bpf.o: proves the read half and exercises the write half.
 *
 *   ./winrw winrw.bpf.o                self-test (read + window write)
 *   ./winrw winrw.bpf.o <addr> <value> write <value> to an absolute address
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define WINSZ 536870912U            /* 512 MiB, saturating MAX_VAR_OFF */

struct ctl {
	uint64_t addr;
	uint64_t len;
	unsigned int op;
	unsigned int pad;
	uint64_t result;
};

enum { OP_GETBASE = 0, OP_KREAD = 1, OP_WRITE = 2 };

static int ctl_fd, src_fd, trigger_fd = -1;
static uint64_t wbase;

/* Run the attached LSM hook once by opening a file. */
static struct ctl call(uint64_t addr, uint64_t len, unsigned int op)
{
	struct ctl c = { addr, len, op, 0, 0 };
	uint32_t key = 0;
	struct ctl out;

	bpf_map_update_elem(ctl_fd, &key, &c, BPF_ANY);
	if (trigger_fd >= 0)
		close(trigger_fd);
	trigger_fd = open("/proc/self/status", O_RDONLY);
	bpf_map_lookup_elem(ctl_fd, &key, &out);
	return out;
}

static uint64_t kread(uint64_t address)
{
	return call(address, 8, OP_KREAD).result;
}

static int window_write(uint64_t target, uint64_t value)
{
	struct ctl c = { target, 8, OP_WRITE, 0, target - wbase };
	uint32_t key = 0;
	struct ctl out;

	bpf_map_update_elem(src_fd, &key, &value, BPF_ANY);
	bpf_map_update_elem(ctl_fd, &key, &c, BPF_ANY);
	if (trigger_fd >= 0)
		close(trigger_fd);
	trigger_fd = open("/proc/self/status", O_RDONLY);
	bpf_map_lookup_elem(ctl_fd, &key, &out);
	return (int)(int64_t)out.result;
}

int main(int argc, char **argv)
{
	struct bpf_object *obj;
	struct bpf_link *link;
	struct bpf_map *wmap;
	uint64_t magic = 0xc0ffee1234abcdd0ULL;

	if (argc < 2) {
		fprintf(stderr, "usage: %s winrw.bpf.o [addr value]\n", argv[0]);
		return 2;
	}

	obj = bpf_object__open_file(argv[1], NULL);
	if (!obj) {
		fprintf(stderr, "open %s: %s\n", argv[1], strerror(errno));
		return 1;
	}
	wmap = bpf_object__find_map_by_name(obj, "wmap");
	if (!wmap || bpf_map__set_value_size(wmap, WINSZ)) {
		fprintf(stderr, "cannot size wmap to %u\n", WINSZ);
		return 1;
	}
	if (bpf_object__load(obj)) {
		fprintf(stderr, "verifier rejected the program\n");
		return 1;
	}
	link = bpf_program__attach_lsm(bpf_object__find_program_by_name(obj, "probe"));
	if (!link) {
		fprintf(stderr, "attach failed\n");
		return 1;
	}
	ctl_fd = bpf_object__find_map_fd_by_name(obj, "ctlmap");
	src_fd = bpf_object__find_map_fd_by_name(obj, "srcmap");

	wbase = call(0, 0, OP_GETBASE).result;
	printf("[+] window base  = 0x%" PRIx64 "\n", wbase);
	printf("[+] window covers 0x%" PRIx64 " .. 0x%" PRIx64 "\n",
	       wbase, wbase + WINSZ - 1);

	if (argc >= 4) {
		uint64_t addr = strtoull(argv[2], NULL, 0);
		uint64_t value = strtoull(argv[3], NULL, 0);

		if (addr < wbase || addr >= wbase + WINSZ) {
			printf("[!] 0x%" PRIx64 " is outside the window\n", addr);
			return 1;
		}
		printf("[+] write 0x%" PRIx64 " -> 0x%" PRIx64 " : %s\n",
		       value, addr, window_write(addr, value) ? "error" : "ok");
		printf("[+] readback        = 0x%" PRIx64 " %s\n", kread(addr),
		       kread(addr) == value ? "MATCH" : "MISMATCH");
		bpf_object__close(obj);
		return 0;
	}

	/* Read half: pull a string out of the running kernel. */
	{
		FILE *f = popen("grep -w execmem_alloc_rw /proc/kallsyms", "r");
		char line[256];

		if (f && fgets(line, sizeof line, f)) {
			uint64_t a = strtoull(line, NULL, 16);
			pclose(f);
			f = NULL;
			printf("[+] kread(0x%" PRIx64 ")  = 0x%" PRIx64 "\n", a, kread(a));
		} else if (f) {
			pclose(f);
		}
	}

	/* Write half: stage a value, write it inside the window, read it back
	 * through the independent read path. */
	{
		uint64_t target = wbase + (1ULL << 20);
		int rc = window_write(target, magic);
		uint64_t got = kread(target);

		printf("[+] write 0x%" PRIx64 " -> window+0x100000 : %s\n",
		       magic, rc ? "error" : "ok");
		printf("[+] readback                     = 0x%" PRIx64 " %s\n",
		       got, got == magic ? "*** WRITE OK ***" : "MISMATCH");
		bpf_object__close(obj);
		return got == magic ? 0 : 1;
	}
}