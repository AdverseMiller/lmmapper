/*
 * Kernel reads through /proc/kcore.
 *
 * Under an integrity lockdown kcore stays readable: LOCKDOWN_KCORE sits above
 * LOCKDOWN_INTEGRITY_MAX, so it is only closed off by a confidentiality
 * lockdown. That makes it the cheapest possible source of kernel memory - no
 * device to create, no driver to bind, no address translation of our own -
 * and it is therefore the default. It cannot write, so the write path always
 * belongs to the vulnerability.
 *
 * kcore is an ELF core image whose program headers describe kernel virtual
 * addresses, so a kernel address is turned into a file offset by locating the
 * segment that contains it. Nothing here is tied to a particular kernel
 * build; the headers are read at run time.
 */

#define _GNU_SOURCE

#include "lmm_rw.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LMM_KCORE_MAX_HEADERS 64

struct kcore_source {
    int descriptor;
    size_t header_count;
    Elf64_Phdr headers[LMM_KCORE_MAX_HEADERS];
};

static int kcore_open(void) {
    int descriptor = open("/proc/kcore", O_RDONLY | O_CLOEXEC);

    if (descriptor < 0) return -errno;
    return descriptor;
}

static int kcore_load_headers(struct kcore_source *source) {
    Elf64_Ehdr header;

    if (pread(source->descriptor, &header, sizeof header, 0) != sizeof header)
        return -EIO;
    if (memcmp(header.e_ident, ELFMAG, SELFMAG) ||
        header.e_ident[EI_CLASS] != ELFCLASS64 ||
        header.e_type != ET_CORE)
        return -EPROTO;
    if (!header.e_phnum || header.e_phnum > LMM_KCORE_MAX_HEADERS)
        return -EPROTO;

    off_t offset = (off_t)header.e_phoff;
    size_t count = 0;

    for (size_t i = 0; i < header.e_phnum; i++) {
        Elf64_Phdr segment;

        if (pread(source->descriptor, &segment, sizeof segment, offset) !=
            sizeof segment)
            return -EIO;
        offset += header.e_phentsize;
        if (segment.p_type != PT_LOAD) continue;
        source->headers[count++] = segment;
    }
    if (!count) return -EPROTO;
    source->header_count = count;
    return 0;
}

static int kcore_read(void *state, uint64_t address, void *destination,
                      size_t size) {
    struct kcore_source *source = state;

    if (!source || !destination) return -EINVAL;

    for (size_t i = 0; i < source->header_count; i++) {
        const Elf64_Phdr *segment = &source->headers[i];
        /* kcore names kernel addresses in p_vaddr; p_paddr holds the physical
         * load address where there is one, which is not what a caller of
         * lmm_rw_read has in hand. */
        uint64_t base = segment->p_vaddr;
        uint64_t extent = segment->p_filesz;

        if (address < base || address - base >= extent) continue;
        if (size > extent - (address - base)) return -EINVAL;

        off_t offset = (off_t)segment->p_offset + (off_t)(address - base);
        size_t done = 0;

        while (done < size) {
            ssize_t transferred =
                pread(source->descriptor, (char *)destination + done,
                      size - done, offset + (off_t)done);

            if (transferred <= 0) return done ? -EIO : -EINVAL;
            done += (size_t)transferred;
        }
        return 0;
    }
    return -EINVAL;
}

static void kcore_close(void *state) {
    struct kcore_source *source = state;

    if (!source) return;
    if (source->descriptor >= 0) close(source->descriptor);
    free(source);
}

/* A segment whose physical address is all ones is described by virtual
 * address alone: kcore reads it through the kernel's own mapping rather than
 * through a fixed stretch of memory. Those segments cover the vmalloc area,
 * and a page there can be re-pointed at different physical frames after
 * kcore was built, so an answer from one cannot be trusted to reflect the
 * memory as it is now. Report coverage only for segments backed by real
 * memory, and let the caller fall back to the primitive for the rest. */
int lmm_rw_kcore_covers(const struct lmm_rw_ops *ops, void *state,
                        uint64_t address) {
    struct kcore_source *source = state;

    if (!ops || !source) return 0;
    for (size_t i = 0; i < source->header_count; i++) {
        const Elf64_Phdr *segment = &source->headers[i];

        if (address < segment->p_vaddr) continue;
        if (address - segment->p_vaddr >= segment->p_filesz) continue;
        return segment->p_paddr != UINT64_MAX;
    }
    return 0;
}

const struct lmm_rw_ops lmm_rw_kcore_ops = {
    .read = kcore_read,
    .write = NULL,
    .close = kcore_close,
};

int lmm_rw_open_kcore(const struct lmm_rw_ops **ops, void **state) {
    struct kcore_source *source;
    int result;

    source = calloc(1, sizeof(*source));
    if (!source) return -ENOMEM;
    source->descriptor = -1;
    result = kcore_open();
    if (result < 0) {
        free(source);
        return result;
    }
    source->descriptor = result;
    result = kcore_load_headers(source);
    if (result) {
        kcore_close(source);
        return result;
    }
    *ops = &lmm_rw_kcore_ops;
    *state = source;
    return 0;
}
