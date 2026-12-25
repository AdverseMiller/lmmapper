/* Arbitrary kernel READ and a 512 MiB-window WRITE via the BPF-LSM
 * context-write bug (c42da1d3ba9d).
 *
 * READ is unbounded: bpf_probe_read_kernel() takes its source as an
 * unsafe_ptr scalar, so no range check applies to it.
 *
 * WRITE has to go through a map value, because the program's destination is
 * ARG_PTR_TO_MEM and the verifier only accepts stack/packet/map-value bases
 * for writable memory - a forged PTR_TO_BTF_ID is rejected outright
 * ("may write into memory pointed by R1 type=trusted_ptr_"). A map value
 * pointer plus a scalar offset is therefore the only writable base, and the
 * verifier bounds that offset two ways:
 *
 *   offset + size <= value_size          (the map's own object size)
 *   offset               <= 536870912   (MAX_VAR_OFF, the pointer window)
 *
 * Negative offsets are rejected too, so the reachable set is exactly
 * [wmap.value, wmap.value + min(value_size, 512 MiB)). Sizing the map at
 * 512 MiB saturates the second limit, which is what WINMASK below encodes.
 *
 * BTF cannot express a 512 MiB type (it stores sizes in 32 bits and the
 * member then "exceeds struct_size"), so wmap's value_size is raised from
 * userspace with bpf_map__set_value_size() before the object is loaded.
 */
#include "vmlinux.h"

#define __uint(name, val) int (*name)[val]
#define __type(name, val) val *name
#define SEC(name) __attribute__((section(name), used))

#define BPF_MAP_TYPE_ARRAY 2

/* Window size minus room for the largest access, so offset+size still fits.
 * Overridable: a small window lands in kmalloc (direct map) instead of
 * vmalloc, which matters when the target is a page-table page. */
#ifndef WINMASK
#define WINMASK 0x1fffffc0ULL
#endif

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

/* Placeholder only; the loader raises value_size to 512 MiB. */
struct winval { __u64 dummy; };
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct winval);
	__uint(max_entries, 1);
} wmap SEC(".maps");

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

enum {
	OP_GETBASE = 0,   /* report wmap.value so userspace can compute offsets */
	OP_KREAD   = 1,   /* read 8 bytes from an absolute kernel address      */
	OP_WRITE   = 2,   /* write srcmap into wmap + (c->result & WINMASK)    */
};

SEC("lsm/file_open")
int probe(struct file *ctx)
{
	__u32 zero = 0;
	struct ctl *c = bpf_map_lookup_elem(&ctlmap, &zero);
	char *wmap_value = (char *)bpf_map_lookup_elem(&wmap, &zero);
	void *src = bpf_map_lookup_elem(&srcmap, &zero);
	struct { __u8 bytes[64]; } buf = {};
	long r;

	if (!c || !wmap_value)
		return 0;

	if (c->op == OP_GETBASE) {
		c->result = (__u64)(unsigned long)wmap_value;
		return 0;
	}

	if (c->op == OP_KREAD) {
		r = (unsigned long)bpf_probe_read_kernel(buf.bytes,
					 (__u32)(c->len & 63),
					 (const void *)(unsigned long)c->addr);
		c->result = *(unsigned long long *)buf.bytes;
		c->len = (r < 0) ? (unsigned long)(-r) : 0;   /* backend errno */
		return 0;
	}

	/* c->addr carries the absolute target; c->result carries the offset
	 * from wmap.value that the verifier is allowed to see. */
	r = (unsigned long)bpf_probe_read_kernel(
			wmap_value + (c->result & (WINMASK & ~7ULL)),
			(__u32)(c->len & 63), src);
	c->result = (unsigned long)r;
	return 0;
}

char _license[] SEC("license") = "GPL";