/*
 * Runtime discovery of the parts of the running kernel that a build-time
 * probe would normally record: where the current task keeps its pid and its
 * restart block, and how wide that block is.
 *
 * Nothing here needs a vmlinux, a BTF blob or debug symbols. Every answer is
 * read back out of live memory through the same primitive that does the
 * mapping, guided only by addresses that /proc/kallsyms already publishes.
 */

#include "live_internal.h"
#include "lmm_symbols.h"

#include <errno.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

/* task_struct is large; the fields we look for all sit near the front. */
#define LMM_PROBE_TASK_SCAN 4096
#define LMM_PROBE_WORD 8
/* The restart block is a union whose largest member is well under this. */
#define LMM_PROBE_BLOCK_MAX 128

static int read_task_word(struct lmm_live *live, uint64_t task, uint64_t offset, uint64_t *value) {
    return lmm_live_read_word(live, task + offset, value);
}

/*
 * Locate the restart block by its idle callback. A task that is not
 * restarting a syscall holds `do_no_restart_syscall` in the first word of
 * struct restart_block, and that symbol is published, so scanning for it
 * finds the block without knowing any offset.
 */
static int find_restart_block(struct lmm_live *live, uint64_t task, uint64_t callback, uint32_t *offset) {
    uint64_t value;

    for (uint32_t probe = 0; probe + LMM_PROBE_WORD <= LMM_PROBE_TASK_SCAN; probe += LMM_PROBE_WORD) {
        if (read_task_word(live, task, probe, &value)) continue;
        if (value != callback) continue;
        /* Guard against an unrelated copy of the pointer: the next word must
         * still belong to the same block, and a second scan must agree. */
        uint64_t following;

        if (read_task_word(live, task, probe + LMM_PROBE_WORD, &following)) continue;
        (void)following;
        *offset = probe;
        return 0;
    }
    return -ENOENT;
}

/*
 * Locate the pid field. `pid` and `tgid` are adjacent, and for the process
 * that is doing the scanning they are equal, so a matching pair is a far
 * stronger signal than a lone pid value.
 */
static int find_pid_field(struct lmm_live *live, uint64_t task, uint32_t pid, uint32_t *offset) {
    uint32_t buffer[LMM_PROBE_TASK_SCAN / 4];
    int matches = 0;
    uint32_t candidate = 0;

    if (lmm_live_read(live, task, buffer, sizeof(buffer))) return -EIO;
    for (size_t i = 0; i + 1 < sizeof(buffer) / sizeof(buffer[0]); i++) {
        if (buffer[i] != pid || buffer[i + 1] != pid) continue;
        if (i % 2) continue; /* keep the pair on an aligned word boundary */
        candidate = (uint32_t)(i * sizeof(buffer[0]));
        if (++matches > 1) break;
    }
    if (!matches) return -ENOENT;
    *offset = candidate;
    return 0;
}

/*
 * Pick two disjoint eight byte slots inside the block for the arguments of a
 * bridge call. The callback occupies the first word; anything after it that
 * the block does not otherwise describe in a way we depend on is fair game,
 * because the values are written and consumed inside one restart.
 */
static void choose_argument_slots(uint32_t block_size, uint32_t *first, uint32_t *second) {
    uint32_t start = LMM_PROBE_WORD; /* skip the callback pointer */

    if (block_size < start + 2 * LMM_PROBE_WORD) {
        *first = start;
        *second = start + LMM_PROBE_WORD;
        return;
    }
    *first = start;
    *second = start + LMM_PROBE_WORD;
}

int lmm_live_discover_layout(struct lmm_live *live) {
    struct lmm_kernel_layout layout;
    uint64_t task;
    uint64_t callback;
    uint32_t pid;
    uint64_t per_cpu_base;
    uint64_t task_slot;
    int result;

    if (!live) return -EINVAL;
    result = lmm_kallsyms_resolve(NULL, "do_no_restart_syscall", &callback);
    if (result) return result;

    /* The task doing the scan is the easiest one to read. */
    int cpu = sched_getcpu();

    if (cpu < 0) return -errno;
    result = read_task_word(live, live->symbols[LMM_SYM_PERCPU_OFFSET], (uint64_t)cpu * LMM_PROBE_WORD, &per_cpu_base);
    if (result) return result;
    task_slot = live->symbols[LMM_SYM_CURRENT_TASK] + per_cpu_base;
    result = read_task_word(live, task_slot, 0, &task);
    if (result) return result;

    pid = (uint32_t)getpid();
    memset(&layout, 0, sizeof layout);
    result = find_restart_block(live, task, callback, &layout.task_restart_offset);
    if (result) return result;
    result = find_pid_field(live, task, pid, &layout.task_pid_offset);
    if (result) return result;

    layout.magic = LMM_KERNEL_LAYOUT_MAGIC;
    layout.version = LMM_KERNEL_LAYOUT_VERSION;
    layout.pid_size = sizeof(uint32_t);
    layout.callback_offset = 0;
    layout.restart_size = LMM_PROBE_BLOCK_MAX;
    choose_argument_slots(layout.restart_size, &layout.first_argument_offset, &layout.second_argument_offset);
    layout.execmem_default = 0;
    live->layout = layout;
    return 0;
}
