#define _GNU_SOURCE
#include "lmm_live_command.h"
#include <sys/utsname.h>
#include "lmm_live.h"
#include "lmm_symbols.h"

#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Hand the module to the kernel's own loader instead of mapping it by hand.
 *
 * finit_module() performs the whole job the live path reproduces piece by
 * piece: it allocates the image, copies it in, applies relocations, sets the
 * section protections and calls the entry point through do_one_initcall().
 * Neither of the two writes that block manual mapping is involved - not the
 * PTE that would make the scratch executable, nor the task's restart block -
 * so no arbitrary write is required.
 *
 * The cost is that it inherits the loader's signature check, which manual
 * mapping sidesteps by never entering load_module(). With
 * CONFIG_MODULE_SIG_FORCE unset, which is the default, an unsigned module is
 * accepted; on an enforcing kernel it is not, and the manual path is the only
 * option left.
 */
static int lmm_loader_load(const char *path) {
    int descriptor;
    long observed;

    descriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) return -errno;
    errno = 0;
    observed = syscall(SYS_finit_module, descriptor, NULL, 0);
    if (observed < 0) observed = -errno;
    if (close(descriptor) && observed >= 0) observed = -errno;
    return observed < 0 ? (int)observed : 0;
}

static int parse_argument(const char *text, uint64_t *value) {
    char *end;
    unsigned long long parsed;

    if (!text || !*text || text[0] == '-') return -EINVAL;
    errno = 0;
    parsed = strtoull(text, &end, 0);
    if (errno || *end) return -EINVAL;
    *value = parsed;
    return 0;
}

/* The running kernel's release, for error messages that have to say which
 * kernel a module was expected to match. */
static const char *kernel_release(void) {
    static char release[64];
    struct utsname system;

    if (!release[0] && !uname(&system)) snprintf(release, sizeof release, "%s", system.release);
    return release[0] ? release : "the running kernel";
}

int lmm_live_command(int argc, char **argv) {
    struct lmm_elf image = {0};
    struct lmm_map_backend backend = {0};
    struct lmm_reloc_report report = {0};
    struct lmm_live *live = NULL;
    uint64_t first;
    uint64_t second;
    uint64_t address = 0;
    int64_t answer = 0;
    enum lmm_transfer transfer = LMM_TRANSFER_DEVMEM;
    const char *module = NULL;
    const char *entry = NULL;
    const char *argument1 = NULL;
    const char *argument2 = NULL;
    const char *object = NULL;
    const char *exit_entry = NULL;
    enum lmm_read_source source = LMM_READ_KCORE;
    enum lmm_write_backend write_backend = LMM_BACKEND_VDUSE;
    bool release = false;
    bool loader = false;
    int positional = 0;
    int result;
    int close_result;

    /* Options may appear in any position; the four positional arguments are
     * the module, the entry point to call in it, and its two arguments. */
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) return 2;
        if (!strncmp(argv[i], "--read=", 7)) {
            if (!strcmp(argv[i] + 7, "kcore")) source = LMM_READ_KCORE;
            else if (!strcmp(argv[i] + 7, "vduse")) source = LMM_READ_VDUSE;
            else return 2;
            continue;
        }
        if (!strncmp(argv[i], "--write=", 8)) {
            if (strcmp(argv[i] + 8, "vduse")) return 2;
            write_backend = LMM_BACKEND_VDUSE;
            continue;
        }
        if (!strncmp(argv[i], "--transfer=", 11)) {
            if (!strcmp(argv[i] + 11, "devmem")) transfer = LMM_TRANSFER_DEVMEM;
            else if (!strcmp(argv[i] + 11, "vduse")) transfer = LMM_TRANSFER_VDUSE;
            else return 2;
            continue;
        }
        if (!strcmp(argv[i], "--release")) {
            release = true;
            continue;
        }
        if (!strcmp(argv[i], "--loader")) {
            loader = true;
            continue;
        }
        if (!strncmp(argv[i], "--object=", 9)) {
            object = argv[i] + 9;
            continue;
        }
        if (!strncmp(argv[i], "--exit=", 7)) {
            exit_entry = argv[i] + 7;
            continue;
        }
        switch (positional) {
        case 0: module = argv[i]; break;
        case 1: entry = argv[i]; break;
        case 2: argument1 = argv[i]; break;
        case 3: argument2 = argv[i]; break;
        default: return 2;
        }
        positional++;
    }
    if (positional < 1) return 2;

    /* Only the module is really required. A module's entry point is its
     * init function unless it says otherwise, and the two arguments most
     * callers pass are zeroes, so naming all four is the exception rather
     * than the rule. */
    if (!entry) entry = "init_module";
    if (!argument1) argument1 = "0";
    if (!argument2) argument2 = "0";

    if (loader) {
        int loader_result = lmm_loader_load(module);

        if (loader_result) {
            fprintf(stderr, "Error: kernel loader rejected %s: %s\n", module, strerror(-loader_result));
            return 1;
        }
        printf("Inserted %s through the kernel loader.\n", module);
        return 0;
    }
    if (parse_argument(argument1, &first) || parse_argument(argument2, &second)) {
        fprintf(stderr, "Map arguments must be unsigned integers in decimal or 0x hexadecimal.\n");
        return 2;
    }
    result = lmm_elf_open(module, &image);
    if (result) {
        fprintf(stderr, "Error: %s: %s\n", module, strerror(-result));
        return 1;
    }

    /* Establish that the module belongs to this kernel before touching any
     * kernel state. A module built against a different one names symbols this
     * kernel does not have, and no amount of mapping will supply them; finding
     * that out here costs a symbol lookup instead of a whole mapping. */
    {
        const char *missing = lmm_reloc_missing_symbol(&image, lmm_kallsyms_resolve, NULL);

        if (missing) {
            fprintf(stderr, "Error: %s requires %s, which %s does not provide.\n",
                    module, missing, kernel_release());
            fprintf(stderr, "Rebuild the module for the running kernel.\n");
            lmm_elf_close(&image);
            return 3;
        }
    }
    result = lmm_live_open_options(&live, &backend, source, write_backend,
                                   transfer, object);
    if (result) {
        fprintf(stderr, "Error: no read/write source available: %s\n", strerror(-result));
        if (result == -ENOENT)
            fprintf(stderr, "Load the backend's prerequisites, or select another "
                            "backend with --write=.\n");
        lmm_elf_close(&image);
        return 1;
    }
    result = lmm_map_image_with_exit(&image, entry, first, second, exit_entry, &backend, lmm_kallsyms_resolve, NULL, &address, &answer, &report);
    if (result) {
        /* Name the module: an exit function it does not have is a different
         * mistake from a bad entry point, and both surface as ENOENT. */
        if (result == -ENOENT)
            fprintf(stderr, "Error: %s defines no %s%s%s\n", module, entry,
                    exit_entry && *exit_entry ? " or " : "",
                    exit_entry && *exit_entry ? exit_entry : "");
        else {
            fprintf(stderr, "Error: mapping failed: %s (%zu of %zu relocations applied)\n",
                    strerror(-result), report.applied, report.total);
            if (report.deferred_symbol)
                fprintf(stderr, "Unresolved symbol: %s.\n", report.deferred_symbol);
        }
    }
    if (address) {
        printf("[+] mapped image at 0x%016" PRIx64 "\n", address);
        printf("[+] driver entry returned %" PRId64 " (0x%" PRIx64 ")\n",
               answer, (uint64_t)answer);
    }
    if (!result && release && address) {
        int release_result = lmm_live_release(live);
        if (release_result) {
            fprintf(stderr, "Explicit release failed: %s\n", strerror(-release_result));
            result = release_result;
        } else {
            printf("Explicitly released the mapped image at 0x%016" PRIx64 ".\n", address);
        }
    }
    if (address && (!release || result)) printf("Mapped image remains allocated at 0x%016" PRIx64 ".\n", address);
    close_result = lmm_live_close(live);
    if (close_result) {
        fprintf(stderr, "CRITICAL: bootstrap restoration failed: %s; keep the RW source available and inspect kernel state.\n", strerror(-close_result));
        result = close_result;
    }
    lmm_elf_close(&image);
    return result ? 1 : 0;
}
