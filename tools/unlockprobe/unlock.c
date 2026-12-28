/* Probe: perform the data-only /dev/mem unlock from a module, and report
 * whether it is reversible.
 *
 * This isolates the unlock mechanism from the bootstrap that carries it. The
 * mapper's bootstrap is kernel-version dependent (the vduse VA/PA confusion is
 * fixed on newer kernels), so testing the unlock through a module answers a
 * different question: given *some* way to write, does the unlock itself work
 * on this kernel, and does restoring put everything back?
 *
 * The writes are exactly the two the mapper makes:
 *   kernel_locked_down = 0                      lifts integrity in one word
 *   clear IORESOURCE_SYSTEM_RAM on every resource in the iomem_resource tree,
 *   which makes RAM look like device memory to devmem_is_allowed()
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/ioport.h>
#include <linux/slab.h>
#include <linux/security.h>

/* Neither the level nor the function that reads it is exported - lockdown.c
 * has no EXPORT_SYMBOL at all - so a module cannot name them. The address comes
 * in as a parameter, resolved from kallsyms by whoever loads the module, which
 * is the same division of labour the mapper uses. */
static unsigned long locked_down_address;
module_param(locked_down_address, ulong, 0);
MODULE_PARM_DESC(locked_down_address, "address of the static kernel_locked_down");

/* Which halves to perform, so the two gates can be told apart. A kernel whose
 * /dev/mem is refused by the resource check alone would be satisfied by the
 * resource writes only, and that decides what a bootstrap primitive has to be
 * able to reach. */
static int do_level = 1;
module_param(do_level, int, 0444);
MODULE_PARM_DESC(do_level, "lower the lockdown level as well (default 1)");

static int do_resources = 1;
module_param(do_resources, int, 0444);
MODULE_PARM_DESC(do_resources, "clear the resource bits as well (default 1)");

extern struct resource iomem_resource;

static unsigned int read_level(void)
{
	return *(unsigned int *)locked_down_address;
}

static unsigned int saved_level;
static struct {
	struct resource *node;
	unsigned long flags;
} saved[256];
static int saved_count;

static int walk(struct resource *root, struct resource *node)
{
	struct resource *child;

	for (; node; node = node->sibling) {
		if (saved_count < (int)ARRAY_SIZE(saved) &&
		    (node->flags & IORESOURCE_SYSTEM_RAM) == IORESOURCE_SYSTEM_RAM) {
			saved[saved_count].node = node;
			saved[saved_count].flags = node->flags;
			saved_count++;
			/* IORESOURCE_BUSY has to go as well: with CONFIG_IO_STRICT_DEVMEM
			 * a busy resource refuses /dev/mem on its own, independently of
			 * whether the system-RAM bits still describe it as RAM. */
			node->flags &= ~((unsigned long)(IORESOURCE_SYSTEM_RAM | IORESOURCE_BUSY));
		}
		child = node->child;
		if (child && walk(root, child)) return 1;
	}
	return 0;
}

static int __init unlock_init(void)
{
	struct resource *root = &iomem_resource;

	if (!locked_down_address) {
		pr_err("unlockprobe: pass locked_down_address=0x...\n");
		return -EINVAL;
	}
	if (do_level) {
		saved_level = read_level();
		*(unsigned int *)locked_down_address = LOCKDOWN_NONE;
	}
	if (do_resources)
		walk(root, root->child);

	pr_info("unlockprobe: level %u -> %u, cleared %d resource(s)\n", saved_level,
		read_level(), saved_count);
	return 0;
}

static void __exit unlock_exit(void)
{
	int i;

	for (i = 0; i < saved_count; i++) saved[i].node->flags = saved[i].flags;
	*(unsigned int *)locked_down_address = saved_level;
	pr_info("unlockprobe: restored level %u and %d resource(s)\n", read_level(), saved_count);
}

module_init(unlock_init);
module_exit(unlock_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("probe: data-only /dev/mem unlock");