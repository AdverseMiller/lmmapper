#include "live_internal.h"
#include "lmm_symbols.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

static const char *const required_symbols[LMM_SYM_COUNT] = {
    [LMM_SYM_RESTART] = "do_no_restart_syscall",
    [LMM_SYM_TOP] = "init_top_pgt",
    [LMM_SYM_PAGE_OFFSET] = "page_offset_base",
    [LMM_SYM_PERCPU_OFFSET] = "__per_cpu_offset",
    [LMM_SYM_CURRENT_TASK] = "current_task",
    [LMM_SYM_FLUSH_TLB] = "flush_tlb_all",
    [LMM_SYM_EXECMEM_ALLOC] = "execmem_alloc_rw",
    [LMM_SYM_EXECMEM_SEAL] = "execmem_restore_rox",
    [LMM_SYM_EXECMEM_FREE] = "execmem_free",
    [LMM_SYM_PGDIR_SHIFT] = "pgdir_shift",
    [LMM_SYM_VMEMMAP_BASE] = "vmemmap_base",
    /* Diagnostic only: a kernel without this symbol still maps modules. */
    [LMM_SYM_VMAP] = "__vmalloc_node_noprof",
};

int lmm_live_profile(struct lmm_live *live) {
    struct utsname system;

    if (!live) return -EINVAL;
    if (uname(&system)) return -errno;
    if (strcmp(system.machine, "x86_64")) return -EOPNOTSUPP;

    /* Every address comes from the running kernel itself. A stock target
     * rarely carries a vmlinux, and under a confidentiality lockdown even
     * that would be of little use, so kallsyms is the only source. */
    for (size_t i = 0; i < LMM_SYM_COUNT; i++) {
        if (lmm_kallsyms_resolve(NULL, required_symbols[i], &live->symbols[i]))
            return -ENOENT;
    }
    return lmm_live_discover_layout(live);
}
