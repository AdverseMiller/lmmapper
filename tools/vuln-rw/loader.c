// Loads probe.bpf.o, attaches it to lsm/file_open, and drives it as an
// arbitrary-kernel-memory read/write probe.
//
// Trigger model: the program runs on every file_open, so each operation is
// armed by writing the control map and then opening /dev/null.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpf/libbpf.h>

struct ctl {
	uint64_t addr;
	uint64_t len;
	uint32_t op;
	uint32_t pad;
	uint64_t result;
};

enum { OP_REPORT = 0, OP_PROBE_READ = 1, OP_FORGED_READ = 2, OP_FORGED_WRITE = 3 };

static int map_fd = -1;
static struct bpf_map *ctlmap;

static int arm(const struct ctl *c)
{
	uint32_t zero = 0;
	return bpf_map__update_elem(ctlmap, &zero, sizeof(zero), c, sizeof(*c), BPF_ANY);
}

/* Opening any file fires the hooked file_open, running the BPF program. */
static int trigger(void)
{
	int fd = open("/dev/null", O_RDONLY);
	if (fd < 0)
		return -errno;
	close(fd);
	return 0;
}

static int run(struct ctl *c)
{
	int r = arm(c);
	if (r)
		return r;
	r = trigger();
	if (r)
		return r;
	uint32_t zero = 0;
	return bpf_map__lookup_elem(ctlmap, &zero, sizeof(zero), c, sizeof(*c), 0);
}

static uint64_t kallsym(const char *name)
{
	FILE *f = fopen("/proc/kallsyms", "re");
	char *line = NULL;
	size_t cap = 0;
	uint64_t out = 0;
	if (!f)
		return 0;
	while (getline(&line, &cap, f) > 0) {
		unsigned long long a;
		char type, sym[256];
		if (sscanf(line, "%llx %c %255s", &a, &type, sym) == 3 &&
		    !strcmp(sym, name)) {
			out = a;
			break;
		}
	}
	free(line);
	fclose(f);
	return out;
}

int main(int argc, char **argv)
{
	const char *objpath = argc > 1 ? argv[1] : "probe.bpf.o";
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_link *link;
	struct ctl c;
	uint64_t target;

	obj = bpf_object__open_file(objpath, NULL);
	if (!obj) {
		fprintf(stderr, "open: %s\n", strerror(errno));
		return 1;
	}
	if (bpf_object__load(obj)) {
		fprintf(stderr, "LOAD FAILED: %s\n", strerror(errno));
		return 1;
	}
	printf("[+] program loaded and verified\n");

	prog = bpf_object__find_program_by_name(obj, "probe");
	if (!prog) {
		fprintf(stderr, "no prog 'probe'\n");
		return 1;
	}
	link = bpf_program__attach_lsm(prog);
	if (!link) {
		fprintf(stderr, "ATTACH FAILED: %s\n", strerror(errno));
		return 1;
	}
	printf("[+] attached to lsm/file_open\n");

	struct bpf_map *map = bpf_object__find_map_by_name(obj, "ctlmap");
	if (!map) {
		fprintf(stderr, "no map ctlmap\n");
		return 1;
	}
	map_fd = bpf_map__fd(map);
	ctlmap = map;

	/* 1. What did the hook really pass? */
	memset(&c, 0, sizeof c);
	c.op = OP_REPORT;
	if (run(&c)) {
		fprintf(stderr, "report failed\n");
		return 1;
	}
	printf("[+] real struct file * from hook = 0x%llx\n",
	       (unsigned long long)c.result);
	uint64_t file_addr = c.result;

	/* 2. Arbitrary read through a plain address. */
	target = kallsym(argc > 2 ? argv[2] : "_stext");
	if (!target) {
		fprintf(stderr, "symbol not found\n");
		return 1;
	}
	memset(&c, 0, sizeof c);
	c.op = OP_PROBE_READ;
	c.addr = target;
	if (run(&c)) {
		fprintf(stderr, "read failed\n");
		return 1;
	}
	printf("[+] read 0x%llx -> ret=%lld value=0x%llx\n",
	       (unsigned long long)target, (long long)(int32_t)(c.result >> 32),
	       (unsigned long long)(uint32_t)c.result);

	/* 3. The forge: verifier must accept a scalar we placed in the ctx slot
	 *    as a trusted `struct file *` and let us dereference it. */
	memset(&c, 0, sizeof c);
	c.op = OP_FORGED_READ;
	c.addr = target;
	if (run(&c)) {
		fprintf(stderr, "forge failed\n");
		return 1;
	}
	printf("[+] forged deref at 0x%llx -> ret=%lld value=0x%llx\n",
	       (unsigned long long)c.addr, (long long)(int32_t)(c.result >> 32),
	       (unsigned long long)(uint32_t)c.result);

	/* Negative control: a clearly bogus kernel address must fault. */
	memset(&c, 0, sizeof c);
	c.op = OP_PROBE_READ;
	c.addr = 0xdeadbeef000ULL;
	if (!run(&c))
		printf("[+] negative control @0x%llx -> ret=%lld (expect nonzero)\n",
		       (unsigned long long)c.addr, (long long)(int32_t)(c.result >> 32));

	/* The hook's own struct file, read both ways, must agree. */
	uint64_t faddr = file_addr;
	uint64_t a = 0, b = 0;
	memset(&c, 0, sizeof c); c.op = OP_PROBE_READ; c.addr = faddr;
	if (!run(&c)) a = (uint32_t)c.result;
	memset(&c, 0, sizeof c); c.op = OP_FORGED_READ; c.addr = faddr;
	if (!run(&c)) b = (uint32_t)c.result;
	printf("[+] struct file @0x%llx: probe_read=0x%llx forged=0x%llx %s\n",
	       (unsigned long long)faddr,
	       (unsigned long long)a, (unsigned long long)b,
	       a == b && a ? "(agree)" : "(MISMATCH)");

	bpf_link__destroy(link);
	bpf_object__close(obj);
	return 0;
}