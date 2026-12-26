# lmmapper

`lmmapper` is an x86-64 userspace mapper for relocatable Linux kernel ELF
objects. It stages sections, resolves symbols, applies relocations, writes an
executable allocation, and calls a named entry point — without the kernel's
module loader, and without its signature check.

That last point is the reason to use it. A kernel running in integrity
lockdown with module signature enforcement will refuse an unsigned `.ko`, but
it will happily execute memory it was handed, because nothing in that path
looks at the object again. `lmmapper` performs the mapping itself, so the
signature check is never reached.

## Layout

- `src/elf.c`, `src/reloc.c`, `src/map.c` — the object file mapper: staging,
  symbol resolution, relocations, and the sequence that places an image.
- `src/rw.c` — the read/write interface every backend implements, including
  the choice of read source.
- `src/rw_kcore.c` — reads through `/proc/kcore`.
- `src/rw_vduse.c` — the vulnerability backend: brings up physical memory
  access through a VDUSE domain.
- `src/rw_devmem.c` — `/dev/mem` as the transfer path, unlocked by two narrow
  patches to the running kernel.
- `src/rw_vuln.c` — an alternative vulnerability backend.
- `src/rw_backend.c` — selects a write backend and a read source.
- `src/live_*.c` — the runtime side: symbol and layout discovery, the call
  bridge, and the operations the mapper invokes on a live kernel.
- `module/` — a small test module.

## How it works

1. A backend supplies kernel virtual-memory `read` and `write` callbacks, a
   writable scratch region, and a maximum transfer size.
2. Symbols are resolved from `/proc/kallsyms` and the kernel's physical load
   address from `/proc/iomem`. Nothing about the running kernel's layout is
   assumed: the offsets the mapper needs are discovered at runtime, so the same
   binary works across kernels of an era without per-kernel data.
3. The mapper prepares its scratch page and its own task's restart block, then
   uses them as a call bridge. Because a syscall can be restarted through
   `restart_block.fn`, overwriting that pointer lets userspace call an arbitrary
   kernel function — here, the executable-memory allocation and permission
   interfaces. The bridge is restored afterwards.
4. The object is laid out, symbols resolved, relocations applied, the image
   uploaded and verified, executable pages sealed, and the entry point
   invoked. The bridge state is restored either way.

Reads come from `/proc/kcore` by default, which integrity lockdown leaves
open. `--read=primitive` keeps reads on the same code that performs the
writes, which is useful when checking the primitive itself.

Writes start on the vulnerability, because that is the only way to change
kernel memory in that mode, and its job is to bring a better primitive up.
Two small patches to the running kernel unlock `/dev/mem`, after which the
transfers and the page-table walks that follow them go through it instead:

- the single `security_locked_down()` call inside `open_port()` is
  neutralised, so the memory driver may be opened. Lowering the lockdown
  level instead would also un-block kexec, PCI, MSR access, ioports and
  everything above that reason, so the call itself is what changes and every
  other reason is left alone.
- `devmem_is_allowed()` is reduced to returning one, which is what building
  without `CONFIG_STRICT_DEVMEM` does. Its only other caller is
  `phys_mem_access_prot_allowed()`, which nothing but the `/dev/mem` mmap
  path calls.

Both are located at run time — the call site by matching the target of a call
against the address kallsyms gives, the other by replacing a whole function
body — so neither depends on a compiler's output or a kernel build. Unlocking
is an improvement rather than a requirement: a kernel with neither function
keeps using the vulnerable mapping.

This matters because the vulnerable mapping reaches memory by faulting a
domain file, and each fault adds to and removes from a page's reverse
mapping. Those pages are not the domain's own, so the accounting cannot
balance and a page that was free can be released twice while it is still on
the per-CPU free list. `/dev/mem` reaches the same memory through the direct
map with no virtual area involved, so none of that happens.

One consequence worth knowing: `/dev/mem` writes reach memory through
`xlate_dev_mem_ptr()`, the direct-map alias, so a page whose alias is
read-only — the kernel's own text and rodata under `CONFIG_STRICT_KERNEL_RWX`
— faults on a write. Reads work anywhere.

## Build and run

Build against the headers for the running kernel. The default flags use
Clang/LLVM; set `KERNEL_MAKE_FLAGS` if your kernel needs another toolchain.

```sh
make
make -C module LLVM=1
```

```sh
./lmmapper module/hello.ko init_module 0 0
./lmmapper module/hello.ko init_module 0 0 --release
```

Options may appear in any position.

| option | meaning |
| --- | --- |
| `--read=kcore\|primitive` | where reads come from (default `kcore`) |
| `--write=vduse\|vuln` | which vulnerable interface performs the writes |
| `--object=PATH` | object the vulnerable interface opens |
| `--release` | free the mapped image after the entry returns |
| `--loader` | hand the object to the kernel's own loader instead |

The two numeric arguments are passed to the entry point. Use `--release` only
if the entry retained no callbacks or other references; otherwise the
allocation stays resident. A cleanup routine must run before freeing any image
that registered kernel objects.

`--loader` is the control case: it shows what the kernel's own path does, and
fails on an unsigned object where a manual map succeeds.

## Limitations

This is not a normal `.ko` load. The kernel module loader does not register
the mapped object or manage its lifecycle, so nothing will find it again by
name, and `lsmod` will not list it. A log message from the mapped object comes
from that object, not from `lmmapper`.

The mapper needs a kernel vulnerability that yields kernel virtual-memory
access. It does not reproduce a particular CVE; it consumes whatever
read/write primitive a backend provides, so a different exploit can be used by
implementing the same three callbacks.