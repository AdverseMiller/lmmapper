#define _GNU_SOURCE
#include "lmm_symbols.h"

#include <stdbool.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* kallsyms is large - well over a hundred thousand lines on a kernel built
 * with CONFIG_KALLSYMS_ALL - and resolving a module needs dozens of symbols.
 * Re-reading and re-scanning the whole file for each one dominated the run, so
 * the table is parsed once and hashed.
 *
 * The cache is keyed on the path it was built from. A run reads one file, so
 * in practice there is one entry; asking for a different path simply rebuilds
 * it rather than serving the wrong table. */

#define KALLSYMS_BUCKETS 262144U

struct kallsym_entry {
    uint64_t address;
    unsigned int count;
    unsigned int length;
    unsigned int name_offset;
    bool saw_zero;
    /* An index, not a pointer: the entry array grows while it is being filled,
     * so a pointer into it would dangle the first time it is reallocated. */
    unsigned int next;
};

#define KALLSYMS_NONE 0xffffffffU

static struct kallsym_entry *cached_entries;
static size_t cached_entry_count;
static unsigned int cached_buckets[KALLSYMS_BUCKETS];
static char *cached_names;
static size_t cached_names_used;
static char cached_path[128];

static unsigned int kallsym_hash(const char *name, size_t length)
{
    unsigned int hash = 2166136261U;

    for (size_t i = 0; i < length; i++) {
        hash ^= (unsigned char)name[i];
        hash *= 16777619U;
    }
    return hash & (KALLSYMS_BUCKETS - 1);
}

static struct kallsym_entry *kallsym_find(const char *name, size_t length)
{
    unsigned int index = cached_buckets[kallsym_hash(name, length)];

    while (index != KALLSYMS_NONE) {
        struct kallsym_entry *entry = &cached_entries[index];

        if (entry->length == length &&
            !memcmp(cached_names + entry->name_offset, name, length))
            return entry;
        index = entry->next;
    }
    return NULL;
}

static int kallsyms_build(const char *path)
{
    FILE *stream = fopen(path, "re");
    char *line = NULL;
    size_t capacity = 0;
    size_t names_capacity = 1U << 22;
    size_t entry_capacity = 1U << 18;
    size_t names_limit = names_capacity;
    size_t entry_limit = entry_capacity;
    char *names;
    struct kallsym_entry *entries;

    if (!stream) return -errno;

    /* Sized up front and never grown, so nothing already stored can be
     * invalidated by a later reallocation. Both are freed on the error path
     * and replaced wholesale on success. */
    names = malloc(names_capacity);
    entries = calloc(entry_capacity, sizeof *entries);
    if (!names || !entries) {
        free(line);
        fclose(stream);
        free(names);
        free(entries);
        return -ENOMEM;
    }

    /* Publish before parsing: kallsym_find reads the published array, and the
     * buckets must be empty for a name not to chain onto the old table. */
    free(cached_entries);
    free(cached_names);
    cached_entries = entries;
    cached_names = names;
    cached_entry_count = 0;
    cached_names_used = 0;
    memset(cached_buckets, 0xff, sizeof cached_buckets);

    while (getline(&line, &capacity, stream) >= 0) {
        unsigned long long address;
        char type;
        int offset = 0;
        char *symbol;
        size_t length;

        if (sscanf(line, "%llx %c %n", &address, &type, &offset) != 2 || !offset) continue;
        symbol = line + offset;
        length = strcspn(symbol, " \t\r\n");
        if (!length || length > 255) continue;

        /* Both arrays are indexed rather than pointed at, so growing them is
         * safe even mid-chain: an index survives a reallocation. Skipping a
         * symbol instead would be silent, and a kernel built with
         * CONFIG_KALLSYMS_ALL runs to hundreds of thousands of them. */
        if (cached_entry_count == entry_limit) {
            size_t grown = entry_limit * 2;
            struct kallsym_entry *bigger = realloc(entries, grown * sizeof *bigger);

            if (!bigger) continue;
            memset(bigger + cached_entry_count, 0,
                   (grown - cached_entry_count) * sizeof *bigger);
            entries = bigger;
            entry_limit = grown;
            cached_entries = entries;
        }
        if (cached_names_used + length + 1 > names_limit) {
            size_t grown = names_limit * 2;
            char *bigger = realloc(names, grown);

            if (!bigger) continue;
            names = bigger;
            names_limit = grown;
            cached_names = names;
        }

        {
            struct kallsym_entry *existing = kallsym_find(symbol, length);

            if (existing) {
                existing->count++;
                if (!address) existing->saw_zero = true;
                continue;
            }
        }
        {
            unsigned int index = (unsigned int)cached_entry_count++;
            struct kallsym_entry *entry = &entries[index];
            unsigned int bucket;

            entry->address = address;
            entry->count = 1;
            entry->saw_zero = !address;
            entry->length = (unsigned int)length;
            entry->name_offset = (unsigned int)cached_names_used;
            memcpy(names + cached_names_used, symbol, length);
            names[cached_names_used + length] = 0;
            cached_names_used += length + 1;

            bucket = kallsym_hash(symbol, length);
            entry->next = cached_buckets[bucket];
            cached_buckets[bucket] = index;
        }
    }

    {
        int failed = ferror(stream) ? -EIO : 0;

        free(line);
        fclose(stream);
        if (failed) {
            free(names);
            free(entries);
            return failed;
        }
    }

    /* Publish only after the whole table is built, so a lookup never sees a
     * half-filled one. */
    snprintf(cached_path, sizeof cached_path, "%s", path);
    return 0;
}

int lmm_kallsyms_resolve(void *context, const char *name, uint64_t *value) {
    const char *path = context ? context : "/proc/kallsyms";
    struct kallsym_entry *entry;
    size_t length;

    if (!name || !*name || !value) return -EINVAL;
    length = strlen(name);

    if (strcmp(cached_path, path)) {
        int built = kallsyms_build(path);

        if (built) return built;
    }

    entry = kallsym_find(name, length);
    if (!entry) return -ENOENT;
    if (entry->saw_zero) return -EACCES;
    if (entry->count > 1) return -ENOTUNIQ;
    *value = entry->address;
    return 0;
}
