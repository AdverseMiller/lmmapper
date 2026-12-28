/* Probe: can a store go *through* a forged pointer?
 *
 * probe.bpf.c records that both routes were closed for an LSM program: a
 * direct BTF store reports "only read is supported" because the pointee is a
 * non-alloc object, and a writable ARG_PTR_TO_MEM accepts only stack, packet
 * and map-value bases. This narrows the question to the one that decides
 * whether the BPF primitive can ever reach an arbitrary address: is the
 * rejection about the *type* being non-allocatable, or about the pointer being
 * forged? A pointer to an allocated object should be writable, so if a forged
 * pointer to such a type is refused while a genuine one is accepted, the limit
 * is the forgery and no amount of retyping will lift it. */
#include "vmlinux.h"

#define __uint(name, val) int (*name)[val]
#define __type(name, val) val *name
#define SEC(name) __attribute__((section(name), used))

#define BPF_MAP_TYPE_ARRAY 2

struct ctl {
	__u64 addr;
	__u64 len;
	__u32 op;
	__u32 pad;
	__u64 result;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct ctl);
	__uint(max_entries, 1);
} ctlmap SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 1);
} srcmap SEC(".maps");

static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *src)
	= (void *)113;
static void *(*bpf_map_lookup_elem)(const void *map, const void *key)
	= (void *)1;

enum { OP_FORGED_STORE = 0, OP_GENUINE_STORE = 1 };

SEC("lsm/file_open")
int probe(struct file *ctx)
{
	__u32 zero = 0;
	struct ctl *c = bpf_map_lookup_elem(&ctlmap, &zero);
	struct ctl *before;

	if (!c)
		return 0;
	before = c;

	if (c->op == OP_FORGED_STORE) {
		/* Forge, then store through the result. */
		*(__u64 *)ctx = c->addr;
		asm volatile("" :: "r"(ctx) : "memory");
		struct file *forged = *(struct file **)ctx;

		*(volatile __u64 *)(unsigned long)forged = c->addr;
		c->result = 1;
	}

	if (c->op == OP_GENUINE_STORE) {
		/* Control: the real hook argument, not a forged one. */
		*(volatile __u64 *)&ctx->f_mode = c->addr;
		c->result = 2;
	}

	(void)before;
	return 0;
}

char _license[] SEC("license") = "GPL";