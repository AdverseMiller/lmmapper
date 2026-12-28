# lmmapper

lmmapper is a simple tool that manually maps unsigned Linux kernel modules in memory

Tested on **Linux 7.3.4** under **Alpine 3.25 (musl)** and **Debian**, with `sig_enforce=Y` :heavy_check_mark:

**Note:** the mapped module is not registered with the kernel's module loader, so `lsmod` will not list it and nothing will find it again by name

**Note:** it is recommended to set a custom entry point like in the `module/` example, and to use `--exit=SYMBOL` when the entry registers kernel objects that must be torn down again

## Parameters:

	<module.ko> <entry> <arg1> <arg2>   the object to map, its entry point, and the two arguments passed to it
	--read=kcore|primitive              where reads come from (by default /proc/kcore)
	--write=vduse|vuln                  which vulnerable interface performs the writes
	--object=PATH                       object the vulnerable interface opens
	--exit=SYMBOL                       call this after the entry returns, to release what it registered
	--release                           free the mapped image after the entry returns
	--loader                            hand the object to the kernel's own loader instead

Options may appear in any position.

## Features:

	Resolves symbols from /proc/kallsyms and the physical load address from /proc/iomem
	Symbol addresses and kernel layout are discovered at runtime, not baked in
	The one struct layout it does assume is confirmed before it is written into, and a kernel that disagrees falls back
	Unlocks /dev/mem by writing two data words, so no instruction in the kernel is altered
	Puts the lockdown level and the resource flags back afterwards, leaving the kernel as it was
	Reads come from /proc/kcore, which integrity lockdown leaves open
	Calls kernel functions from userspace through the task's own restart block
	Applies relocations, uploads the image, verifies it, and seals the executable pages
	Falls back to the vulnerable mapping when the unlock is not available
	--loader shows what the kernel's own path does, and fails where a manual map succeeds

## Layout

- `src/elf.c`, `src/reloc.c`, `src/map.c` — the object file mapper: staging, symbol resolution, relocations, and the sequence that places an image.
- `src/rw.c` — the read/write interface every backend implements, including the choice of read source.
- `src/rw_kcore.c` — reads through `/proc/kcore`.
- `src/rw_vduse.c` — the vulnerability backend: brings up physical memory access through a VDUSE domain.
- `src/rw_devmem.c` — `/dev/mem` as the transfer path, unlocked by two data words rather than by patching any code.
- `src/rw_vuln.c` — an alternative vulnerability backend.
- `src/rw_backend.c` — selects a write backend and a read source.
- `src/live_*.c` — the runtime side: symbol and layout discovery, the call bridge, and the operations the mapper invokes on a live kernel.
- `module/` — small test modules.
- `tools/retarget_vermagic.py` — rewrites a module's `vermagic` after the build so one object can be offered to both the mapper and the loader.

## Building:

- Install a C toolchain and make: https://www.gnu.org/software/make/
- Install the headers and build tree for the kernel you are targeting
- Build against the headers for the running kernel; the default flags use Clang/LLVM
- Set `KERNEL_MAKE_FLAGS` if your kernel needs another toolchain

```sh
make
make -C module LLVM=1
```

```sh
./lmmapper module/hello.ko init_module 0 0
./lmmapper module/hello.ko init_module 0 0 --release
```

## Requirements:

- A kernel with a vulnerability that yields kernel virtual-memory read and write. lmmapper does not reproduce a particular CVE; it consumes whatever primitive a backend provides, so a different exploit can be used by implementing the same three callbacks.
- The VDUSE and vdpa stack must be present (`/dev/vduse/control`) and a vdpa device must be bindable, because that is where the physical-memory primitive comes from.
- Return from the module entry as fast as you can, and do not create an infinite loop in it. A manually mapped module is not managed by the loader, so nothing will call it again or clean up after it.
- Use `--release` only if the entry retained no callbacks or other references. A cleanup routine must run before freeing any image that registered kernel objects, or the objects outlive the memory they point into.

## Common issues

### The module maps but `lsmod` does not show it

This is expected. The kernel module loader is not involved, so the object is never registered and has no lifecycle. Nothing will find it by name again, and a log message from the mapped object comes from that object, not from lmmapper.

### `Key was rejected by service`

Signature enforcement is working as intended. `--loader` hands the object to the kernel's own path and is refused on an unsigned object; a manual map succeeds because nothing in that path looks at the object again. This is the control case, not a failure.

### `/dev/mem` opens but every write returns EPERM

`CONFIG_STRICT_DEVMEM` is compiled in and has no runtime switch of its own, so the mapper clears `IORESOURCE_SYSTEM_RAM` from the resource tree to make RAM look like device memory. The whole tree has to be walked: the kernel image is registered as a *child* of the System RAM resource, so `Kernel code`, `Kernel rodata`, `Kernel data` and `Kernel bss` each describe a span of RAM and each would keep refusing its own pages. If the `struct resource` layout is not the one assumed, the mapper notices, puts the lockdown level back, and keeps using the vulnerable mapping instead.

### A write through `/dev/mem` faults

`/dev/mem` writes reach memory through `xlate_dev_mem_ptr()`, the direct-map alias, so a page whose alias is read-only — the kernel's own text and rodata under `CONFIG_STRICT_KERNEL_RWX` — faults on a write. Reads work anywhere. This is why the unlock is done with data rather than by patching code.

### The mapper leaves the kernel altered between runs

It should not. The lockdown level and the resource flags are restored on close, and the restore travels the same primitive that made them — which is why the read source has to outlive the backend. If a run is interrupted hard enough that the restore never happens, reboot before trying again.

## Creators and contributors

Modelled on [kdmapper](https://github.com/TheCruZ/kdmapper) by
[TheCruZ](https://github.com/TheCruZ), whose interface this follows.

Have Fun!!