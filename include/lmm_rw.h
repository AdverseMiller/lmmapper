#ifndef LMM_RW_H
#define LMM_RW_H

#include <stddef.h>
#include <stdint.h>

/* The mapper owns execution and allocation. An RW source supplies only kernel virtual-memory transfers and a writable scratch region it is safe to borrow temporarily. */
/* Where reads come from. Writes always stay on the vulnerability. */
enum lmm_read_source {
    LMM_READ_KCORE = 0,/* /proc/kcore where it can be trusted, vduse otherwise */
    LMM_READ_VDUSE,    /* the vulnerable mapping for reads as well */
};

/* Which vulnerable interface performs the writes. vduse is the only one;
 * the enum remains so a second one can be added without touching callers. */
enum lmm_write_backend {
    LMM_BACKEND_VDUSE = 0,
};

/* Which interface carries reads and writes once the primitive is up.
 *
 * The primitive can unlock /dev/mem - clearing the lockdown level and the
 * resource flags that make the kernel refuse it - after which /dev/mem does
 * the transferring. That is the default: it avoids faulting the domain file
 * on every access, which is both slower and the source of the get_page()
 * warning when a named frame belongs to the slab allocator.
 *
 * LMM_TRANSFER_VDUSE skips the unlock and uses the vulnerable mapping for
 * everything, which is what a kernel where the unlock does not apply needs. */
enum lmm_transfer {
    LMM_TRANSFER_DEVMEM = 0,/* unlock /dev/mem and transfer through it */
    LMM_TRANSFER_VDUSE,     /* transfer through the vulnerable mapping */
};

struct lmm_rw_ops {
    int (*read)(void *state, uint64_t address, void *destination, size_t size);
    int (*write)(void *state, uint64_t address, const void *source, size_t size);
    void (*close)(void *state);
};

struct lmm_rw {
    const struct lmm_rw_ops *ops;
    void *state;
    /* Optional alternate source for reads. Installing one leaves writes on
     * the vulnerability and moves reads somewhere cheaper. */
    const struct lmm_rw_ops *reader;
    void *reader_state;
    uint64_t scratch_address;
    size_t scratch_size;
    size_t max_transfer;
};

int lmm_rw_bind(struct lmm_rw *rw, const struct lmm_rw_ops *ops, void *state, uint64_t scratch_address, size_t scratch_size, size_t max_transfer);
int lmm_rw_read(const struct lmm_rw *rw, uint64_t address, void *destination, size_t size);
int lmm_rw_write(const struct lmm_rw *rw, uint64_t address, const void *source, size_t size);
void lmm_rw_close(struct lmm_rw *rw);

/* Route reads through a different source, for instance /proc/kcore, which an
 * integrity lockdown leaves open and which needs no device at all. Writes are
 * unaffected. Returns -EINVAL when the source cannot read. */
int lmm_rw_set_reader(struct lmm_rw *rw, const struct lmm_rw_ops *ops, void *state);

/* Build a read-only source over /proc/kcore. On success *ops and *state are
 * filled and the caller hands them to lmm_rw_set_reader(); on failure the
 * negative errno explains why kcore is unavailable, most often because the
 * lockdown is at confidentiality level. */
/* Whether the kcore reader can be trusted for an address, as opposed to
 * merely being able to answer for it. */
int lmm_rw_kcore_covers(const struct lmm_rw_ops *ops, void *state,
                        uint64_t address);

/* Opens a write backend and installs the requested read source. */
int lmm_rw_backend_open(struct lmm_rw *rw, enum lmm_read_source source,
                        enum lmm_write_backend backend,
                        enum lmm_transfer transfer, const char *object);

int lmm_rw_open_kcore(const struct lmm_rw_ops **ops, void **state);

/* Example adapter backed by the module/ RW-only test device. */

/* Adapter backed by a manually mapped BPF-LSM program that abuses a verifier
 * bug for the kernel read/write primitive. object_path may be NULL to use the
 * default build product. Reads reach any kernel address; writes reach a
 * 512 MiB window anchored at the program's map and return -ERANGE outside it. */

/* Adapter backed by CVE-2026-99683 (vduse VA/PA confusion). It faults the
 * vduse domain file to map one chosen *physical* page read/write, then
 * translates kernel virtual addresses to physical ones before using it.
 * object_path may be NULL. Returns -ENOENT when the vduse interfaces are
 * absent, so the caller can report "drivers not loaded?". */
int lmm_rw_open_vduse(struct lmm_rw *rw, enum lmm_transfer transfer);

/* Release everything lmm_rw_open_vduse acquired: close descriptors, destroy
 * the vduse and vdpa devices and remove the vhost-vdpa node, so the vduse
 * stack modules can be unloaded afterwards. Safe to call twice. */
void lmm_vduse_release(void);

#endif
