/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BINDER_INTERNAL_H
#define _LINUX_BINDER_INTERNAL_H

#include <linux/atomic.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <uapi/linux/android/binderfs.h>

struct binder_node;

struct binder_context {
	struct binder_node *binder_context_mgr_node;
	struct mutex context_mgr_node_lock;

	kuid_t binder_context_mgr_uid;
	const char *name;
};

/**
 * struct binder_device - information about a binder device node
 * @hlist:          list of binder devices (only used for misc devices)
 * @miscdev:        information about a binder misc device node
 * @context:        binder context information
 * @binderfs_inode: This is the inode of a binderfs device node if present
 * @is_binderfs:    true if allocated dynamically via binderfs
 * @ref:            reference count protecting device lifetime until release
 */
struct binder_device {
	struct hlist_node hlist;
	struct miscdevice miscdev;
	struct binder_context context;
	struct inode *binderfs_inode;
	bool is_binderfs;
	atomic_t ref;
};

struct binder_transaction_log_entry {
	int debug_id;
	int debug_id_done;
	int call_type;
	int from_proc;
	int from_thread;
	int target_handle;
	int to_proc;
	int to_thread;
	int to_node;
	int data_size;
	int offsets_size;
	int return_error_line;
	uint32_t return_error;
	uint32_t return_error_param;
	char context_name[BINDERFS_MAX_NAME + 1];
};

struct binder_transaction_log {
	atomic_t cur;
	bool full;
	struct binder_transaction_log_entry entry[32];
};

static inline void binder_get_device(struct binder_device *device)
{
	if (device)
		atomic_inc(&device->ref);
}

static inline void binder_put_device(struct binder_device *device)
{
	if (device && atomic_dec_and_test(&device->ref)) {
		if (device->is_binderfs)
			kfree(device->context.name);
		kfree(device);
	}
}

extern struct binder_transaction_log binder_transaction_log;
extern struct binder_transaction_log binder_transaction_log_failed;

extern char *binder_devices_param;
extern const struct file_operations binder_fops;
extern const struct file_operations binder_state_fops;
extern const struct file_operations binder_stats_fops;
extern const struct file_operations binder_transactions_fops;
extern const struct file_operations binder_transaction_log_fops;

#ifdef CONFIG_ANDROID_BINDERFS
extern int __init init_binderfs(void);
#else
static inline int __init init_binderfs(void)
{
	return 0;
}
#endif

#endif /* _LINUX_BINDER_INTERNAL_H */
