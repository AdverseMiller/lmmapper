# Replacing `helper.ko` with a vulnerability

Goal (per the project README): drop the dependency on the legitimate `helper.ko`
module and instead obtain the kernel read/write primitive from a *vulnerability*,
while still manually mapping and executing a module.

Target kernel: **7.3.5-zen1**, x86-64. Latest 7.3 stable is **7.3.10**, so every
fix in 7.3.6..7.3.10 is *absent* here. All findings below are fixes that landed
after 7.3.5.

> **Trap:** `/lib/modules/$(uname -r)/build` -> `/usr/src/linux-zen-current` is
> **7.3.10**, not 7.3.5. Grepping that tree shows the *fixed* code. The configs
> are identical apart from the version header line, so config analysis is valid,
> but source inspection is not.

## Candidate screening

The mapper's contract (`include/lmm_rw.h`) needs *arbitrary kernel virtual
address* read **and** write, including page-table entries, plus a >=64-byte
writable non-exec scratch page inside one 4 KiB page. That rules out most of the
memory-corruption fixes in the window, because a one-shot UAF/OOB is not an
*addressable, repeatable* RW interface.

Not reachable on this config, so not candidates:

| Bug | Why not |
|---|---|
| CVE-2026-139281 (netfilter conntrack reasm, CVSS 9.1) | `CONFIG_NETFILTER` **and** `CONFIG_IPV6` unset |
| CVE-2026-99513 (NFS lockd UAF) | `CONFIG_NFS_FS`, `CONFIG_SUNRPC` unset |
| XFS pNFS | `CONFIG_XFS_FS` unset |
| `RDMA/rxe` `IB_WR_REG_MR` arbitrary deref | `CONFIG_INFINIBAND` unset |
| RFCOMM slab-UAF | `CONFIG_BT_RFCOMM` unset |
| bpf split-BTF `btf->types` OOB write | needs module BTF; `CONFIG_DEBUG_INFO_BTF_MODULES` off |
| UFFDIO_MOVE / batched-unmap PTE overruns | need a *folded* PMD; x86-64/4K already clamps |
| `tls` field-spanning write | benign: 52-byte write at offset 4 ends exactly at `sizeof(union)==56` |

## The one that works: BPF-LSM context write (CVE fixed by `c42da1d3ba9d`)

`lsm_verifier_ops` wires `->is_valid_access` straight to `btf_ctx_access()`,
which never inspects `enum bpf_access_type`. Every other caller either routes
through `bpf_tracing_btf_ctx_access()` or open-codes a `type != BPF_READ` test
first. So for BPF LSM a **store into the context passes verification**.

Confirmed live on 7.3.5 — the verifier log shows the store accepted, and the
reload stamped as a trusted pointer:

```
18: (79) r1 = *(u64 *)(r0 +0)      ; r1 = our scalar from the map
19: (7b) *(u64 *)(r6 +0) = r1      ; STORE INTO CTX -- accepted (the bug)
20: (79) r3 = *(u64 *)(r6 +0)      ; reload
func 'bpf_lsm_file_open' arg0 has btf_id 79730 type STRUCT 'file'
21: R3=trusted_ptr_file()          ; our scalar is now a "trusted" kernel pointer
```

Two independent confirmations, `struct file` (via `lsm/file_open`) and
`struct inode` (via `lsm/inode_permission`) both yield `trusted_ptr_*`.

### What it buys: arbitrary kernel READ — proven

`bpf_probe_read_kernel()`'s `unsafe_ptr` argument accepts a plain scalar, so
combined with the above we can read any kernel VA. Verified end-to-end by
reading the running kernel's own banner out of memory:

```
[+] found "Linux ve" at 0xffffffff99812c20 (rodata+0x212c20)
[+] read back from kernel: "Linux version 7.3.5-zen1 (root@gentoo)
    (clang version 22.1.8, LLD 22.1.8) # ZEN SMP PREEMPT_DYNA"
```

Cross-checks that passed: forged-pointer read and scalar-address read agree on
the same address; a bogus address (`0xdeadbeef000`) returns a helper error
instead of data.

### What blocks it: arbitrary kernel WRITE

Both routes to a write are closed *for an LSM program specifically*:

1. Direct store through the forged BTF pointer -> `only read is supported`.
   Reached via `kernel/bpf/verifier.c`: when `env->ops->btf_struct_access` is
   absent (LSM has none) and the object is not a program-allocated object,
   `atype != BPF_READ` is rejected.
2. Using the forged address as `bpf_probe_read_kernel()`'s `dst` -> rejected
   because `ARG_PTR_TO_MEM` is documented "(stack, packet, map value)" and the
   check rejects *any* `PTR_TO_BTF_ID` base type for writable-mem args. A plain
   scalar `dst` is rejected too.

So this bug gives a **read** primitive plus a trusted pointer, not a write.

## Consequence for the project

`helper.ko` supplies both directions. A BPF-LSM-only backing can replace the
read half but **not** the write half, so it cannot by itself drive
`lmm_live_write()` (module image upload, relocations, PTE sealing,
`task->restart_block`).

Remaining option for the write half: the **arg-tracking verifier bugs**
(`6185d4fc6e64` "join of fp+0" and `cdefba74b53f` "don't trust pointers spilled
in slots a callee can write", both fixing `bf0c571f7feb`, both in 7.3.7). Those
give out-of-bounds access on **map values**, which *are* writable
(`MEM_ALLOC`, id > 0), so stores are allowed there. Turning a map-relative OOB
into an absolute address needs a pointer redirect (e.g. an adjacent object's
pointer field), which is the remaining work.

Note `struct bpf_array` keeps `value` as a *flexible array member*, not a
redirectable pointer, so the classic "repoint `array->value`" trick does not
apply directly to array maps.

## Reproducing

```sh
# bpftool is not installed; build it from the kernel tree (needs root, tree is root-owned)
/bin/csu /bin/sh -c 'cd /lib/modules/$(uname -r)/build && make -C tools/bpf/bpftool'
BT=/lib/modules/$(uname -r)/build/tools/bpf/bpftool/bpftool
$BT btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
# bpf_lsm_file_open has BTF id 65386; bpf_lsm_inode_permission has 83853

clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I. -w -c probe.bpf.c -o probe.bpf.o
K=/lib/modules/$(uname -r)/build/tools/bpf/bpftool/bootstrap/libbpf
gcc -O2 -o loader loader.c -I$K/include -L$K -lbpf -lelf -lz -lpthread
/bin/csu ./loader ./probe.bpf.o _stext     # needs CAP_BPF; unprivileged BPF is off
```

Gate that matters: `kernel.unprivileged_bpf_disabled = 2`, and userns root does
**not** help (`bpf()` still returns `EPERM`), so this backing requires real
`CAP_BPF` — the same privilege level `helper.ko` demanded (uid 0 + `CAP_SYS_RAWIO`).