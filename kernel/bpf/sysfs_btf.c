// SPDX-License-Identifier: GPL-2.0
/*
 * Provide /sys/kernel/btf/vmlinux for CO-RE and userspace BPF loaders.
 */
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>

extern char __weak __start_BTF[];
extern char __weak __stop_BTF[];

static ssize_t btf_vmlinux_read(struct file *file, struct kobject *kobj,
				struct bin_attribute *bin_attr,
				char *buf, loff_t off, size_t count)
{
	if (!__start_BTF || __stop_BTF <= __start_BTF)
		return 0;

	memcpy(buf, __start_BTF + off, count);
	return count;
}

static struct bin_attribute bin_attr_btf_vmlinux __ro_after_init = {
	.attr = { .name = "vmlinux", .mode = 0444 },
	.read = btf_vmlinux_read,
};

static struct kobject *btf_kobj;

static int __init btf_vmlinux_init(void)
{
	btf_kobj = kobject_create_and_add("btf", kernel_kobj);
	if (!btf_kobj)
		return -ENOMEM;

	if (__start_BTF && __stop_BTF > __start_BTF)
		bin_attr_btf_vmlinux.size = __stop_BTF - __start_BTF;

	return sysfs_create_bin_file(btf_kobj, &bin_attr_btf_vmlinux);
}

subsys_initcall(btf_vmlinux_init);
