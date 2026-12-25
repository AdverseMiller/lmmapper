#include "lmm_rw.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int lmm_rw_bind(struct lmm_rw *rw, const struct lmm_rw_ops *ops, void *state, uint64_t scratch_address, size_t scratch_size, size_t max_transfer) {
    if (!rw || !ops || !ops->read || !ops->write || !scratch_address || !scratch_size || !max_transfer) return -EINVAL;
    if (scratch_address > UINT64_MAX - (scratch_size - 1)) return -EOVERFLOW;
    *rw = (struct lmm_rw) {.ops = ops, .state = state, .scratch_address = scratch_address, .scratch_size = scratch_size, .max_transfer = max_transfer};
    return 0;
}

/* Reads may be served by a separate source when one has been installed; the
 * write path always stays on the vulnerability. */
static const struct lmm_rw_ops *read_ops(const struct lmm_rw *rw) {
    return rw->reader ? rw->reader : (rw->ops && rw->ops->read ? rw->ops : NULL);
}

static int valid_transfer(const struct lmm_rw *rw, uint64_t address, const void *buffer, size_t size) {
    if (!rw || !read_ops(rw) || !rw->ops || !rw->ops->write || !rw->max_transfer || !buffer || !size) return -EINVAL;
    if (address > UINT64_MAX - (size - 1)) return -EOVERFLOW;
    return 0;
}

int lmm_rw_read(const struct lmm_rw *rw, uint64_t address, void *destination, size_t size) {
    unsigned char *bytes = destination;
    int result = valid_transfer(rw, address, destination, size);

    if (result) return result;
    for (size_t offset = 0; offset < size;) {
        size_t chunk = size - offset;
        const struct lmm_rw_ops *source;
        void *context;

        if (chunk > rw->max_transfer) chunk = rw->max_transfer;
        source = read_ops(rw);
        context = rw->reader ? rw->reader_state : rw->state;

        /* A read source that reaches memory through the kernel's own mapping
         * can answer for an address whose backing has since moved elsewhere,
         * and its answer would then be stale. Where that source cannot be
         * trusted for this address, read through the primitive instead: it
         * translates the address every time and sees the memory as it is
         * now. */
        if (rw->reader && rw->ops && rw->ops->read &&
            !lmm_rw_kcore_covers(source, context, address + offset)) {
            source = rw->ops;
            context = rw->state;
            if (getenv("LMM_TRACE")) {
                static unsigned fallbacks;

                if (++fallbacks <= 12)
                    fprintf(stderr, "[rw] fallback #%u at 0x%llx\n",
                            fallbacks, (unsigned long long)(address + offset));
            }
        }
        if (getenv("LMM_TRACE"))
            fprintf(stderr, "[rw] read 0x%llx +%zu via %s\n",
                    (unsigned long long)(address + offset), chunk,
                    rw->reader && source == rw->ops ? "primitive" : "reader");
        result = source->read(context, address + offset, bytes + offset,
                              chunk);
        if (getenv("LMM_TRACE"))
            fprintf(stderr, "[rw] read 0x%llx -> %d\n",
                    (unsigned long long)(address + offset), result);
        if (result) return result;
        offset += chunk;
    }
    return 0;
}

int lmm_rw_write(const struct lmm_rw *rw, uint64_t address, const void *source, size_t size) {
    const unsigned char *bytes = source;
    int result = valid_transfer(rw, address, source, size);

    if (result) return result;
    for (size_t offset = 0; offset < size;) {
        size_t chunk = size - offset;

        if (chunk > rw->max_transfer) chunk = rw->max_transfer;
        result = rw->ops->write(rw->state, address + offset, bytes + offset, chunk);
        if (result) return result;
        offset += chunk;
    }
    return 0;
}

int lmm_rw_set_reader(struct lmm_rw *rw, const struct lmm_rw_ops *ops, void *state) {
    if (!rw || !ops || !ops->read) return -EINVAL;
    rw->reader = ops;
    rw->reader_state = state;
    return 0;
}

void lmm_rw_close(struct lmm_rw *rw) {
    if (!rw) return;
    if (rw->reader && rw->reader->close) rw->reader->close(rw->reader_state);
    if (rw->ops && rw->ops->close) rw->ops->close(rw->state);
    memset(rw, 0, sizeof(*rw));
}
