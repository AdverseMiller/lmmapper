#ifndef LMM_DEVMEM_H
#define LMM_DEVMEM_H

#include "lmm_rw.h"

#include <stddef.h>
#include <stdint.h>

/* /dev/mem as a kernel read/write primitive.
 *
 * Two things keep it away from kernel memory under an integrity lockdown, and
 * each needs its own narrow patch, applied through the vulnerability:
 *
 *   open_port() in drivers/char/mem.c asks security_locked_down() about
 *   LOCKDOWN_DEV_MEM. The test inside is "active level >= reason", so an
 *   integrity lockdown refuses it. Lowering the lockdown level as a whole
 *   would also un-block kexec, PCI, MSR access, ioports and everything else
 *   above that reason, so instead the single call inside open_port is
 *   neutralised and every other reason is left alone.
 *
 *   CONFIG_STRICT_DEVMEM makes devmem_is_allowed() refuse RAM. Replacing that
 *   function's body with "return 1" is the same as building without
 *   STRICT_DEVMEM. It reaches no other driver: its only callers are the
 *   /dev/mem range checks and phys_mem_access_prot_allowed(), which nothing
 *   but the /dev/mem mmap path calls.
 *
 * Both patches are located at run time. The call site is found by matching
 * the target of a five byte call against the address kallsyms gives for
 * security_locked_down, and the second is a whole-body replacement, so neither
 * depends on a particular compiler output or kernel build.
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

/* Apply the two patches using the given primitive, then open /dev/mem. On
 * success *out holds an unlocked device; the patches stay in place until
 * lmm_devmem_close(), because the range checks run on every access rather
 * than only at open. Returns a negative errno when the kernel does not look
 * like it has the functions to patch, or /dev/mem cannot be opened. */
int lmm_devmem_unlock(struct lmm_rw *bootstrap, struct lmm_devmem **out);

/* Transfers must not straddle a page: the kernel walks one page at a time and
 * a read-only alias faults the whole call. */
int lmm_devmem_read(struct lmm_devmem *device, uint64_t physical,
                    void *destination, size_t size);
int lmm_devmem_write(struct lmm_devmem *device, uint64_t physical,
                     const void *source, size_t size);

/* Puts both patched words back. The caller should have stopped routing
 * transfers through the device first: /dev/mem cannot write the kernel's own
 * text, which is where one of the two words lives, so these have to travel
 * the primitive that applied them. */
void lmm_devmem_restore(struct lmm_devmem *device);

/* Closes the device and frees it. Safe to call on NULL. */
void lmm_devmem_release(struct lmm_devmem *device);

/* Both of the above, in that order. */
void lmm_devmem_close(struct lmm_devmem *device);

#endif
