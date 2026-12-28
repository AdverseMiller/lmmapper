// SPDX-License-Identifier: GPL-2.0-only
/* Chooses where reads and writes come from.
 *
 * The write path always belongs to the vulnerability: it is the only way to
 * change kernel memory while integrity lockdown is in force. Reads have a
 * choice. /proc/kcore is open under that lockdown and needs no device of its
 * own, so it is the default; --read=vduse keeps reads on the same code
 * that performs the writes, which is what you want when checking that the
 * primitive itself works.
 *
 * Reads served by a source that reaches memory through the kernel's own
 * mapping are only trusted where that mapping cannot move, so a source that
 * describes the vmalloc area is used for the rest of the address space only
 * when nothing better is available. See lmm_rw_read. */

#include "lmm_rw.h"
#include "lmm_live.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int install_reader(struct lmm_rw *rw, enum lmm_read_source source) {
    const struct lmm_rw_ops *ops;
    void *state;
    int result;

    if (source == LMM_READ_VDUSE) return 0;

    result = lmm_rw_open_kcore(&ops, &state);
    if (result) {
        /* An explicit request for vduse tolerates kcore being
         * absent; asking for kcore does not. */
        if (source == LMM_READ_KCORE) return result;
        return 0;
    }
    return lmm_rw_set_reader(rw, ops, state);
}

int lmm_rw_backend_open(struct lmm_rw *rw, enum lmm_read_source source,
                        enum lmm_write_backend backend,
                        enum lmm_transfer transfer, const char *object) {
    int result;

    if (!rw) return -EINVAL;
    (void)object;/* the vuln backend took an object path; vduse needs none */

    /* The read source is installed first: a backend that can reach memory by
     * virtual address uses it for its own layout discovery and page-table
     * walks, so one source serves every read rather than one per component. */
    result = install_reader(rw, source);
    if (result) return result;

    (void)backend;
    switch (backend) {
    case LMM_BACKEND_VDUSE:
        result = lmm_rw_open_vduse(rw, transfer);
        break;
    default:
        return -EINVAL;
    }
    if (result) {
        lmm_rw_close(rw);
        return result;
    }
    return 0;
}

int lmm_live_open(struct lmm_live **out, struct lmm_map_backend *backend) {
    return lmm_live_open_options(out, backend, LMM_READ_KCORE,
                                 LMM_BACKEND_VDUSE, LMM_TRANSFER_DEVMEM, NULL);
}

int lmm_live_open_options(struct lmm_live **out, struct lmm_map_backend *backend,
                          enum lmm_read_source source,
                          enum lmm_write_backend write_backend,
                          enum lmm_transfer transfer, const char *object) {
    struct lmm_rw rw = {0};
    int result;

    if (!out || !backend) return -EINVAL;
    result = lmm_rw_backend_open(&rw, source, write_backend, transfer, object);
    if (result) return result;
    return lmm_live_open_with_rw(&rw, out, backend);
}
