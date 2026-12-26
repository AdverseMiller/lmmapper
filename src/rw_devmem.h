#ifndef LMM_DEVMEM_H
#define LMM_DEVMEM_H

#include "lmm_rw.h"

#include <stddef.h>
#include <stdint.h>

/* /dev/mem as a kernel read/write primitive.
 *
 * Two things keep it away from kernel memory under an integrity lockdown, and
 * both are opened by writing data - no instruction in the kernel is altered,
 * so nothing depends on a particular compiler output or kernel build.
 *
 *   The lockdown level is a plain static in .bss rather than __ro_after_init.
 *   Writing zero to it lifts every integrity restriction at once. That is
 *   broader than needed - kexec, PCI, MSR access and ioports come along with
 *   it - but the level is restored afterwards, and it is the only switch there
 *   is: the alternative was to neutralise one call inside open_port(), which
 *   meant patching text.
 *
 *   CONFIG_STRICT_DEVMEM makes devmem_is_allowed() refuse RAM. It is compiled
 *   in and has no switch of its own, but it reaches RAM only through
 *   region_intersects(), whose match is "(resource->flags & SYSTEM_RAM) ==
 *   SYSTEM_RAM". struct resource keeps those flags in writable data, so
 *   clearing the bit on the resources registered directly under
 *   iomem_resource makes RAM look like device memory.
 *
 * Both changes are reversible and are undone on close. While they are in place
 * page_is_ram() answers no for ordinary memory, so the window should stay as
 * short as the work allows.
 *
 * Once unlocked, /dev/mem is preferred over the vulnerable mapping for
 * transfers. It reaches memory through the direct map with no virtual area
 * involved at all, so nothing is added to or removed from a page's reverse
 * mapping, which is what the vulnerable mapping could not avoid.
 *
 * Writes reach memory through xlate_dev_mem_ptr(), the direct-map alias, so a
 * page whose alias is read-only - the kernel's own text and rodata under
 * STRICT_KERNEL_RWX - faults on a write. Reads work anywhere. */

struct lmm_devmem;

/* Apply the two data changes using the given primitive, then open /dev/mem. On
 * success *out holds an unlocked device; the changes stay in place until
 * lmm_devmem_close(), because both are consulted on every access rather than
 * only at open. Returns a negative errno when /dev/mem cannot be opened. */
int lmm_devmem_unlock(struct lmm_rw *bootstrap, struct lmm_devmem **out);

/* Transfers must not straddle a page: the kernel walks one page at a time and
 * a read-only alias faults the whole call. */
int lmm_devmem_read(struct lmm_devmem *device, uint64_t physical,
                    void *destination, size_t size);
int lmm_devmem_write(struct lmm_devmem *device, uint64_t physical,
                     const void *source, size_t size);

/* Puts both changes back. The caller should have stopped routing transfers
 * through the device first: /dev/mem cannot write the kernel's read-only
 * sections, and although neither change lives there, the primitive that made
 * them is the one that undoes them. */
void lmm_devmem_restore(struct lmm_devmem *device);

/* Closes the device and frees it. Safe to call on NULL. */
void lmm_devmem_release(struct lmm_devmem *device);

/* Both of the above, in that order. */
void lmm_devmem_close(struct lmm_devmem *device);

#endif
