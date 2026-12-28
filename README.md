# lmmapper

lmmapper is a simple tool that manually maps unsigned Linux kernel modules in memory

The only required argument is the module. Everything else is optional and defaults to mapping the module's `init_module` with two zero arguments.

```sh
./lmmapper module/hello.ko
```

Tested on **Linux 7.3.4** with `sig_enforce=Y` and integrity lockdown :heavy_check_mark:

| Kernel | Release | Modules |
| --- | --- | --- |
| Debian 13 | `7.3.4+deb13-amd64` | 4,225 |
| Debian 13 RT | `7.3.4+deb13-rt-amd64` | 4,198 |
| Fedora 45 | `7.3.4-300.fc45.x86_64` | 4,886 |
| openSUSE Tumbleweed | `7.3.4-1-default` | 5,450 |
| Bazzite | `7.3.4-ogc8.1.fc45.x86_64` | 5,101 |

Also verified on Alpine 3.25 (musl). No offset or signature is baked in for any of them: symbols and layout are discovered at runtime, so an unlisted 7.3.x kernel with the same vulnerability behaves the same.

**Note:** the mapped module is not registered with the kernel's module loader, so `lsmod` will not list it and nothing will find it again by name

**Note:** it is recommended to set a custom entry point like in the `module/` example, and to use `--exit=SYMBOL` when the entry registers kernel objects that must be torn down again

## Parameters:

	<module.ko>                         the object to map; the only required argument
	[entry]                              entry point to call, default init_module
	[arg1] [arg2]                       arguments passed to it, default 0 and 0
	--read=kcore|vduse                  where reads come from (by default /proc/kcore)
	--write=vduse                        which vulnerable interface performs the writes (the only one)
	--transfer=devmem|vduse                what carries the transfers (by default /dev/mem)
	--object=PATH                       object the vulnerable interface opens
	--exit=SYMBOL                       call this after the entry returns, to release what it registered
	--release                           free the mapped image after the entry returns
	--loader                            hand the object to the kernel's own loader instead

Options may appear in any position. A module built against a different kernel is rejected before anything in the kernel is touched, naming the symbol it needs.

## Before the first run

lmmapper needs a kernel with a vulnerability that yields kernel read and write, plus the VDUSE and vdpa stack to build the primitive on. Load the stack once per boot:

```sh
sudo modprobe vduse
sudo modprobe vhost_vdpa
sudo modprobe virtio_vdpa
```

`/dev/vduse/control` should exist and `/sys/bus/vdpa/drivers/virtio_vdpa` should be present. lmmapper names whichever one is missing when it is not, so the message tells you which `modprobe` is outstanding. Then run as root:

```sh
sudo ./lmmapper module/hello.ko
```

To map the example module's own entry point rather than `init_module`, pass it explicitly:

```sh
sudo ./lmmapper module/hello.ko hello_entry 0 0 --release
```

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

The build looks for libbpf under `/usr/src/linux*/tools/bpf/bpftool`, since which kernel tree holds it changes when a kernel is swapped in. If it is not found the build says so; point `LIBBPF` at the directory containing `libbpf.a` if yours lives elsewhere.

```sh
./lmmapper module/hello.ko
./lmmapper module/hello.ko --release
./lmmapper module/hello.ko hello_entry 0 0 --release
```

## Requirements:

- A kernel with a vulnerability that yields kernel virtual-memory read and write. lmmapper does not reproduce a particular CVE; it consumes whatever primitive a backend provides, so a different exploit can be used by implementing the same three callbacks. VDUSE is the only backend shipped.
- The VDUSE and vdpa stack must be loaded (`modprobe vduse vhost_vdpa virtio_vdpa`, see *Before the first run*) and a vdpa device must be bindable, because that is where the physical-memory primitive comes from.
- The module must be built against the running kernel. A mismatch is fatal and is reported as the symbol that is missing; rebuild the module rather than working around it.
- Return from the module entry as fast as you can, and do not create an infinite loop in it. A manually mapped module is not managed by the loader, so nothing will call it again or clean up after it.
- Use `--release` only if the entry retained no callbacks or other references. A cleanup routine must run before freeing any image that registered kernel objects, or the objects outlive the memory they point into.

## Common issues

### The module maps but `lsmod` does not show it

This is expected. The kernel module loader is not involved, so the object is never registered and has no lifecycle. Nothing will find it by name again, and a log message from the mapped object comes from that object, not from lmmapper.

### `Key was rejected by service`

Signature enforcement is working as intended. `--loader` hands the object to the kernel's own path and is refused on an unsigned object; a manual map succeeds because nothing in that path looks at the object again. This is the control case, not a failure.

### The unlock does not apply, or you would rather not touch /dev/mem

`--transfer=vduse` skips the unlock entirely and carries every transfer through the vulnerable mapping. It reaches the same memory and produces the same result; it is slower per access, because each one faults the domain file, and that fault calls `get_page()` on the frame named. When the slab allocator owns that frame the kernel warns at `mm.h:2128` and skips taking the reference. The default avoids this by moving the transfers to `/dev/mem` before any of them happen.

### `/dev/mem` opens but every write returns EPERM

`CONFIG_STRICT_DEVMEM` is compiled in and has no runtime switch of its own, so the mapper clears `IORESOURCE_SYSTEM_RAM` from the resource tree to make RAM look like device memory. The whole tree has to be walked: the kernel image is registered as a *child* of the System RAM resource, so `Kernel code`, `Kernel rodata`, `Kernel data` and `Kernel bss` each describe a span of RAM and each would keep refusing its own pages. If the `struct resource` layout is not the one assumed, the mapper notices, puts the lockdown level back, and keeps using the vulnerable mapping instead.

### A write through `/dev/mem` faults

`/dev/mem` writes reach memory through `xlate_dev_mem_ptr()`, the direct-map alias, so a page whose alias is read-only — the kernel's own text and rodata under `CONFIG_STRICT_KERNEL_RWX` — faults on a write. Reads work anywhere. This is why the unlock is done with data rather than by patching code.

### The mapper leaves the kernel altered between runs

It should not. The lockdown level and the resource flags are restored on close, and the restore travels the same primitive that made them — which is why the read source has to outlive the backend. If a run is interrupted hard enough that the restore never happens, reboot before trying again.

### `Error: module.ko requires SYMBOL, which <release> does not provide.`

The module was built against a different kernel. `SYMBOL` is one the module's relocations reference and the running kernel does not have — `mutex_init_generic` is the common case, absent from a PREEMPT_RT build. Rebuild the module for the running kernel. This is checked before anything in the kernel is touched, so nothing is left half-done.

### `no read/write source available: No such file or directory`

The VDUSE and vdpa stack is not loaded. Run the three `modprobe`s under *Before the first run*. lmmapper prints the path it could not find, which identifies the outstanding one.

