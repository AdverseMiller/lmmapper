// SPDX-License-Identifier: GPL-2.0-only
/* The smallest module that does something observable: it prints on load.
 * Used to prove lmmapper can map and run a module without the helper. */

#include <linux/module.h>
#include <linux/kernel.h>

static int __init hello_init(void)
{
	pr_info("hello from a manually mapped module\n");
	return 0;
}

static void __exit hello_exit(void)
{
	pr_info("goodbye from the manually mapped module\n");
}

module_init(hello_init);
module_exit(hello_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("lmmapper hello world");