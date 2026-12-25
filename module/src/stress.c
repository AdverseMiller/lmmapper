// SPDX-License-Identifier: GPL-2.0-only
/* A module that exercises more of the mapping path than printing a line.
 *
 * Everything here is reachable only if the mapper did its job: the image has
 * to be written correctly, relocations in both code and data have to be
 * applied, symbols imported from the kernel have to resolve, and the pages
 * have to be executable before the entry point runs. A single missing
 * relocation shows up as a wrong answer rather than a crash, so the checks
 * report what they found instead of merely succeeding.
 *
 * The module is deliberately not registered with the kernel loader: nothing
 * may depend on being findable by name, and anything that needs module
 * context would be testing the loader rather than the mapper. */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sort.h>

/* Entry points, which is all a manually mapped object needs to export: the
 * kernel never sees this module, so nothing else about it is reachable. */
int stress_run(void);
int stress_repeat(void);

/* A table of pointers and strings in a data section. Every entry needs a
 * relocation to become a valid kernel address, and the strings need the
 * image to have been written at all. */
static const char *const names[] = {
	"alpha", "bravo", "charlie", "delta", "echo",
	"foxtrot", "golf", "hotel", "india", "juliett",
};

static const char *const expected[] = {
	"alpha", "bravo", "charlie", "delta", "echo",
	"foxtrot", "golf", "hotel", "india", "juliett",
};

/* Grows the image so the transfer crosses page and chunk boundaries. */
static unsigned char scratch_area[16 * 1024];
static int compare_desc(const void *left, const void *right)
{
	int a = *(const int *)left;
	int b = *(const int *)right;

	return (b > a) - (b < a);
}

/* Walks the pointer table and checks each string against its expectation.
 * Exercises relocations in .rodata and calls into exported kernel code. */
static int stress_check_table(void)
{
	int failures = 0;

	for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
		if (strcmp(names[i], expected[i])) {
			pr_err("stress: name %zu is \"%s\", expected \"%s\"\n",
			       i, names[i], expected[i]);
			failures++;
		}
	}
	return failures;
}

/* Allocates, fills, sorts and frees. Exercises the allocator, a qsort
 * callback reached through a function pointer, and arithmetic. */
static int stress_check_allocation(void)
{
	int *values = kmalloc_array(512, sizeof(*values), GFP_KERNEL);
	int failures = 0;

	if (!values) {
		pr_err("stress: allocation failed\n");
		return 1;
	}
	for (int i = 0; i < 512; i++)
		values[i] = (i * 2654435761u) ^ (i << 3);

	sort(values, 512, sizeof(*values), compare_desc, NULL);

	if (values[0] <= values[1]) {
		pr_err("stress: sort did not order the array\n");
		failures++;
	}
	for (int i = 1; i < 512; i++) {
		if (values[i - 1] < values[i]) {
			pr_err("stress: order broke at %d\n", i);
			failures++;
			break;
		}
	}

	/* The scratch area must survive a round trip through memory. */
	for (size_t i = 0; i < sizeof(scratch_area); i++)
		scratch_area[i] = (unsigned char)(i ^ 0x5a);
	for (size_t i = 0; i < sizeof(scratch_area); i++) {
		if (scratch_area[i] != (unsigned char)(i ^ 0x5a)) {
			pr_err("stress: scratch corrupted at %zu\n", i);
			failures++;
			break;
		}
	}

	kfree(values);
	return failures;
}

/* Formats into a buffer, which pulls in more kernel code and more data. */
static int stress_check_formatting(void)
{
	char buffer[128];
	int failures = 0;
	int written;

	written = snprintf(buffer, sizeof buffer, "%s-%s-%d",
			   names[0], names[9], 4242);
	if (written != strlen(buffer)) {
		pr_err("stress: format length mismatch\n");
		failures++;
	}
	if (strcmp(buffer, "alpha-juliett-4242")) {
		pr_err("stress: formatted \"%s\"\n", buffer);
		failures++;
	}
	return failures;
}

/* The entry point the mapper calls. It runs every check and reports a
 * single line saying how many failed. */
int stress_run(void)
{
	int failures;

	failures = stress_check_table();
	failures += stress_check_allocation();
	failures += stress_check_formatting();

	if (failures)
		pr_err("stress: %d check(s) failed\n", failures);
	else
		pr_info("stress: all checks passed\n");

	return failures;
}

/* A second entry point, to show the mapped image stays callable and that
 * nothing about the first call was one-shot. */
int stress_repeat(void)
{
	int failures = stress_check_table();

	pr_info("stress: second entry reported %d\n", failures);
	return failures;
}

module_init(stress_run);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("lmmapper mapping stress test");