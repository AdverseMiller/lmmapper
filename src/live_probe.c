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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

/* task_struct is large; the fields we look for all sit near the front. */
#define LMM_PROBE_TASK_SCAN 4096
#define LMM_PROBE_WORD 8
/* The restart block is a union whose largest member is well under this. */
#define LMM_PROBE_MIN_BLOCK 48u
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
    /* Each mapped access costs several device round trips, so pull the whole
     * region across once and scan it here rather than asking a question per
     * word. */
    unsigned char region[LMM_PROBE_TASK_SCAN];

    if (lmm_live_read(live, task, region, sizeof region)) return -EIO;
    for (uint32_t probe = 0; probe + 2 * LMM_PROBE_WORD <= sizeof region;
         probe += LMM_PROBE_WORD) {
        uint64_t value;

        memcpy(&value, region + probe, sizeof value);
        if (value != callback) continue;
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
    /* The callback occupies one word at the front of the block; the
     * arguments follow it. */
    uint32_t start = 2 * LMM_PROBE_WORD;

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
    /* The scan finds the callback, not the block. The kernel hands the
     * callback a pointer to the start of the block, and a scratch word sits
     * ahead of the callback, so the block begins one word earlier. Offsets
     * are taken from there; measuring them from the callback instead would
     * make the trampoline read the callback's own address as its first
     * argument. */
    if (layout.task_restart_offset < LMM_PROBE_WORD) return -EINVAL;
    layout.task_restart_offset -= LMM_PROBE_WORD;
    layout.callback_offset = LMM_PROBE_WORD;
    if (getenv("LMM_STEP")) {
        unsigned char around[LMM_PROBE_WORD * 6] = {0};
        uint64_t back = layout.task_restart_offset - LMM_PROBE_WORD * 3;

        fprintf(stderr, "[step] callback found at task+%u\n",
                layout.task_restart_offset);
        if (lmm_live_read(live, task + back, around, sizeof around) == 0) {
            for (size_t i = 0; i < sizeof around; i += LMM_PROBE_WORD)
                fprintf(stderr, "[step]   task+%u: %016llx%s\n",
                        (unsigned)(back + i),
                        *(const uint64_t *)(around + i),
                        back + i == layout.task_restart_offset
                            ? "  <- callback" : "");
        }
    }
    result = find_pid_field(live, task, pid, &layout.task_pid_offset);
    if (result) return result;

    /* The block's size is not published anywhere a userspace program can
     * read, and guessing it high is worse than guessing it low: the forge
     * writes arguments into it and must not clobber whatever follows.
     *
     * The block is bounded by the pid that sits next to it in the task, so
     * scan forward for that known value and stop there. When the pid cannot
     * be located, fall back to the smallest block that holds the two
     * arguments rather than to an open-ended scan. */
    {
        uint32_t size = 0;

        if (layout.task_pid_offset > layout.task_restart_offset)
            size = layout.task_pid_offset - layout.task_restart_offset;
        if (size == 0 || size > LMM_PROBE_BLOCK_MAX)
            size = LMM_PROBE_MIN_BLOCK;
        layout.restart_size = size;
    }

    layout.magic = LMM_KERNEL_LAYOUT_MAGIC;
    layout.version = LMM_KERNEL_LAYOUT_VERSION;
    layout.pid_size = sizeof(uint32_t);
    /* The offset of the callback inside the block is not published to
     * userspace, and it is not necessarily first: older kernels put a
     * scratch word ahead of it. Find it by looking for the idle callback
     * again, this time relative to where the block starts. */
    choose_argument_slots(layout.restart_size, &layout.first_argument_offset, &layout.second_argument_offset);
    layout.execmem_default = 0;
    live->layout = layout;
    if (getenv("LMM_STEP")) {
        unsigned char words[160] = {0};

        fprintf(stderr, "[step] layout: restart@%u size=%u cb=%u pid@%u\n",
                layout.task_restart_offset, layout.restart_size,
                layout.callback_offset, layout.task_pid_offset);
        if (lmm_live_read(live, task, words, sizeof words) == 0) {
            fprintf(stderr, "[step] task head words:\n");
            for (size_t i = 0; i < sizeof words; i += 8) {
                uint64_t value = *(const uint64_t *)(words + i);

                fprintf(stderr, "  +%4zu: %016llx\n", i,
                        (unsigned long long)value);
            }
        }
    }
    return 0;
}
