/* SPDX-License-Identifier: GPL-2.0 */
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/fsnotify.h>
#include <linux/gfp.h>
#include <linux/idr.h>
#include <linux/init.h>
#include <linux/ipc_namespace.h>
#include <linux/kdev_t.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/magic.h>
#include <linux/major.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/parser.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock_types.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/xattr.h>
#include <uapi/linux/android/binder.h>
#include <uapi/linux/android/binderfs.h>

#include "binder_internal.h"

#define FIRST_INODE 1
#define SECOND_INODE 2
#define INODE_OFFSET 3
#define BINDERFS_MAX_MINOR (MINORMASK + 1)
static dev_t binderfs_dev;

enum binderfs_stats_mode {
	STATS_NONE,
	STATS_GLOBAL,
};

struct binderfs_mount_opts {
	int max;
	enum binderfs_stats_mode stats_mode;
};

enum {
	Opt_max,
	Opt_stats_mode,
	Opt_err
};

static const match_table_t tokens = {
	{ Opt_max, "max=%d" },
	{ Opt_stats_mode, "stats=%s" },
	{ Opt_err, NULL }
};

/**
 * struct binderfs_info - information about a binderfs mount
 * @ipc_ns:         The ipc namespace the binderfs mount belongs to.
 * @control_dentry: This records the dentry of this binderfs mount
 *                  binder-control device.
 * @root_uid:       uid that needs to be used when a new binder device is
 *                  created.
 * @root_gid:       gid that needs to be used when a new binder device is
 *                  created.
 * @mount_opts:     The mount options in use.
 * @min_idr:        idr tracking allocated minor numbers for binder devices.
 * @mutex:          mutex protecting min_idr and device creation/removal.
 */
struct binderfs_info {
	struct ipc_namespace *ipc_ns;
	struct dentry *control_dentry;
	kuid_t root_uid;
	kgid_t root_gid;
	struct binderfs_mount_opts mount_opts;
	struct idr min_idr;
	struct mutex mutex;
};

static inline struct binderfs_info *BINDERFS_I(const struct inode *inode)
{
	return inode->i_sb->s_fs_info;
}

static const struct dentry_operations binderfs_dentry_operations = {
	.d_delete = always_delete_dentry,
};

/**
 * binderfs_new_device - allocate a new binder device in a binderfs mount
 * @info:   the binderfs_info of the mount
 * @req:    binderfs_device struct with name; major and minor are filled out
 * @uid:    uid to assign to the new device inode
 * @gid:    gid to assign to the new device inode
 */
static int binderfs_new_device(struct binderfs_info *info,
			       struct binderfs_device *req,
			       kuid_t uid, kgid_t gid)
{
	int minor, ret;
	struct inode *inode = NULL;
	struct dentry *dentry, *root;
	struct binder_device *device;
	struct super_block *sb;
	struct qstr name;
	char *dup_name = NULL;

	root = info->control_dentry->d_parent;
	sb = root->d_sb;

	if (strchr(req->name, '/'))
		return -EINVAL;

	dup_name = kstrdup(req->name, GFP_KERNEL);
	if (!dup_name)
		return -ENOMEM;

	device = kzalloc(sizeof(*device), GFP_KERNEL);
	if (!device) {
		kfree(dup_name);
		return -ENOMEM;
	}

	mutex_lock(&info->mutex);

	/* Minor 0 is reserved for binder-control */
	minor = idr_alloc(&info->min_idr, device, 1,
			  min_t(int, info->mount_opts.max, BINDERFS_MAX_MINOR),
			  GFP_KERNEL);
	if (minor < 0) {
		ret = minor;
		goto err_unlock;
	}

	ret = -ENOMEM;
	inode = new_inode(sb);
	if (!inode)
		goto err_idr_remove;

	inode->i_ino = minor + INODE_OFFSET;
	inode->i_mtime = inode->i_atime = inode->i_ctime = CURRENT_TIME;
	init_special_inode(inode, S_IFCHR | 0600,
			   MKDEV(MAJOR(binderfs_dev), minor));
	inode->i_fop = &binder_fops;
	inode->i_uid = uid;
	inode->i_gid = gid;
	inode->i_private = device;

	device->binderfs_inode = inode;
	device->is_binderfs = true;
	device->context.binder_context_mgr_uid = INVALID_UID;
	device->context.name = dup_name;
	mutex_init(&device->context.context_mgr_node_lock);
	atomic_set(&device->ref, 1);

	name.name = dup_name;
	name.len = strlen(dup_name);
	name.hash = full_name_hash(dup_name, name.len);

	inode_lock(d_inode(root));
	dentry = d_lookup(root, &name);
	if (dentry) {
		dput(dentry);
		inode_unlock(d_inode(root));
		ret = -EEXIST;
		goto err_iput;
	}

	dentry = d_alloc(root, &name);
	if (!dentry) {
		inode_unlock(d_inode(root));
		ret = -ENOMEM;
		goto err_iput;
	}

	d_add(dentry, inode);
	fsnotify_create(d_inode(root), dentry);
	inode_unlock(d_inode(root));

	mutex_unlock(&info->mutex);

	req->major = MAJOR(binderfs_dev);
	req->minor = minor;

	return 0;

err_iput:
	/* evict_inode will remove idr entry and free device/dup_name */
	mutex_unlock(&info->mutex);
	iput(inode);
	return ret;

err_idr_remove:
	idr_remove(&info->min_idr, minor);
err_unlock:
	mutex_unlock(&info->mutex);
	kfree(device);
	kfree(dup_name);
	return ret;
}

static long binderfs_ctl_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	struct binderfs_info *info = BINDERFS_I(file_inode(file));
	struct binderfs_device __user *device = (struct binderfs_device __user *)arg;
	struct binderfs_device device_req;
	int ret = -EINVAL;

	switch (cmd) {
	case BINDER_CTL_ADD:
		ret = copy_from_user(&device_req, device, sizeof(device_req));
		if (ret) {
			ret = -EFAULT;
			break;
		}
		device_req.name[BINDERFS_MAX_NAME] = '\0';
		if (device_req.name[0] == '\0') {
			ret = -EINVAL;
			break;
		}
		ret = binderfs_new_device(info, &device_req,
					  info->root_uid, info->root_gid);
		if (ret < 0)
			break;
		ret = copy_to_user(device, &device_req, sizeof(device_req));
		if (ret)
			ret = -EFAULT;
		break;
	default:
		break;
	}

	return ret;
}

static void binderfs_evict_inode(struct inode *inode)
{
	struct binder_device *device = inode->i_private;
	struct binderfs_info *info = BINDERFS_I(inode);

	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);

	if (!S_ISCHR(inode->i_mode) || !device)
		return;

	mutex_lock(&info->mutex);
	idr_remove(&info->min_idr, MINOR(inode->i_rdev));
	mutex_unlock(&info->mutex);

	binder_put_device(device);
}

static int binderfs_parse_mount_opts(char *data,
				     struct binderfs_mount_opts *opts)
{
	char *p;

	opts->max = BINDERFS_MAX_MINOR;
	opts->stats_mode = STATS_NONE;

	while ((p = strsep(&data, ",")) != NULL) {
		substring_t args[MAX_OPT_ARGS];
		int token;
		int option;

		if (!*p)
			continue;

		token = match_token(p, tokens, args);
		switch (token) {
		case Opt_max:
			if (match_int(&args[0], &option) ||
			    option < 0 || option > BINDERFS_MAX_MINOR)
				return -EINVAL;
			opts->max = option;
			break;
		case Opt_stats_mode:
			if (!strcmp(args[0].from, "global"))
				opts->stats_mode = STATS_GLOBAL;
			else
				return -EINVAL;
			break;
		default:
			return -EINVAL;
		}
	}

	return 0;
}

static int binderfs_remount(struct super_block *sb, int *flags, char *data)
{
	struct binderfs_info *info = sb->s_fs_info;

	return binderfs_parse_mount_opts(data, &info->mount_opts);
}

static void binderfs_put_super(struct super_block *sb)
{
	struct binderfs_info *info = sb->s_fs_info;

	if (!info)
		return;

	if (info->ipc_ns)
		put_ipc_ns(info->ipc_ns);

	idr_destroy(&info->min_idr);
	kfree(info);
	sb->s_fs_info = NULL;
}

static const struct super_operations binderfs_super_ops = {
	.statfs = simple_statfs,
	.drop_inode = generic_delete_inode,
	.evict_inode = binderfs_evict_inode,
	.remount_fs = binderfs_remount,
	.put_super = binderfs_put_super,
};

static int binderfs_unlink(struct inode *dir, struct dentry *dentry)
{
	struct binderfs_info *info = BINDERFS_I(dir);

	/* Do not allow unlinking binder-control */
	if (dentry == info->control_dentry)
		return -EPERM;

	return simple_unlink(dir, dentry);
}

static const struct inode_operations binderfs_dir_inode_operations = {
	.lookup = simple_lookup,
	.unlink = binderfs_unlink,
};

static const struct file_operations binder_ctl_fops = {
	.owner = THIS_MODULE,
	.open = nonseekable_open,
	.unlocked_ioctl = binderfs_ctl_ioctl,
	.compat_ioctl = binderfs_ctl_ioctl,
	.llseek = noop_llseek,
};

static int binderfs_binder_ctl_create(struct super_block *sb)
{
	int minor = 0;
	struct dentry *dentry;
	struct inode *inode = NULL;
	struct dentry *root = sb->s_root;
	struct binderfs_info *info = sb->s_fs_info;
	struct qstr name = QSTR_INIT("binder-control", 14);

	name.hash = full_name_hash(name.name, name.len);

	inode = new_inode(sb);
	if (!inode)
		return -ENOMEM;

	inode->i_ino = SECOND_INODE;
	inode->i_mtime = inode->i_atime = inode->i_ctime = CURRENT_TIME;
	init_special_inode(inode, S_IFCHR | 0600,
			   MKDEV(MAJOR(binderfs_dev), minor));
	inode->i_fop = &binder_ctl_fops;
	inode->i_uid = info->root_uid;
	inode->i_gid = info->root_gid;
	inode->i_private = NULL;

	dentry = d_alloc(root, &name);
	if (!dentry) {
		iput(inode);
		return -ENOMEM;
	}

	info->control_dentry = dentry;
	d_add(dentry, inode);

	return 0;
}

static struct dentry *binderfs_create_dir(struct dentry *parent,
					  const char *name)
{
	struct dentry *dentry;
	struct inode *inode;
	struct super_block *sb = parent->d_sb;
	struct qstr qname;

	qname.name = name;
	qname.len = strlen(name);
	qname.hash = full_name_hash(name, qname.len);

	dentry = d_alloc(parent, &qname);
	if (!dentry)
		return ERR_PTR(-ENOMEM);

	inode = new_inode(sb);
	if (!inode) {
		dput(dentry);
		return ERR_PTR(-ENOMEM);
	}

	inode->i_ino = get_next_ino();
	inode->i_mode = S_IFDIR | 0755;
	inode->i_mtime = inode->i_atime = inode->i_ctime = CURRENT_TIME;
	inode->i_op = &simple_dir_inode_operations;
	inode->i_fop = &simple_dir_operations;
	set_nlink(inode, 2);

	d_add(dentry, inode);
	inc_nlink(d_inode(parent));

	return dentry;
}

static struct dentry *binderfs_create_file(struct dentry *parent,
					   const char *name,
					   const struct file_operations *fops,
					   void *data)
{
	struct dentry *dentry;
	struct inode *inode;
	struct super_block *sb = parent->d_sb;
	struct qstr qname;

	qname.name = name;
	qname.len = strlen(name);
	qname.hash = full_name_hash(name, qname.len);

	dentry = d_alloc(parent, &qname);
	if (!dentry)
		return ERR_PTR(-ENOMEM);

	inode = new_inode(sb);
	if (!inode) {
		dput(dentry);
		return ERR_PTR(-ENOMEM);
	}

	inode->i_ino = get_next_ino();
	inode->i_mode = S_IFREG | 0444;
	inode->i_mtime = inode->i_atime = inode->i_ctime = CURRENT_TIME;
	inode->i_fop = fops;
	inode->i_private = data;

	d_add(dentry, inode);

	return dentry;
}

static int init_binder_logs(struct super_block *sb)
{
	struct dentry *binder_logs_root_dir, *dentry;

	binder_logs_root_dir = binderfs_create_dir(sb->s_root, "binder_logs");
	if (IS_ERR(binder_logs_root_dir))
		return PTR_ERR(binder_logs_root_dir);

	dentry = binderfs_create_file(binder_logs_root_dir, "stats",
				      &binder_stats_fops, NULL);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	dentry = binderfs_create_file(binder_logs_root_dir, "state",
				      &binder_state_fops, NULL);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	dentry = binderfs_create_file(binder_logs_root_dir, "transactions",
				      &binder_transactions_fops, NULL);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	dentry = binderfs_create_file(binder_logs_root_dir, "transaction_log",
				      &binder_transaction_log_fops,
				      &binder_transaction_log);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	dentry = binderfs_create_file(binder_logs_root_dir,
				      "failed_transaction_log",
				      &binder_transaction_log_fops,
				      &binder_transaction_log_failed);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	return 0;
}

static bool binder_feature_freeze_notification = true;
static bool binder_feature_oneway_spam_detection = true;
static bool binder_feature_extended_error = true;

static int binder_features_show(struct seq_file *m, void *unused)
{
	bool *feature = m->private;

	seq_printf(m, "%d\n", *feature);

	return 0;
}

static int binder_features_open(struct inode *inode, struct file *file)
{
	return single_open(file, binder_features_show, inode->i_private);
}

static const struct file_operations binder_features_fops = {
	.owner = THIS_MODULE,
	.open = binder_features_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

static int init_binder_features(struct super_block *sb)
{
	struct dentry *dentry, *dir;

	dir = binderfs_create_dir(sb->s_root, "features");
	if (IS_ERR(dir))
		return PTR_ERR(dir);

	dentry = binderfs_create_file(dir, "freeze_notification",
				      &binder_features_fops,
				      &binder_feature_freeze_notification);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	dentry = binderfs_create_file(dir, "oneway_spam_detection",
				      &binder_features_fops,
				      &binder_feature_oneway_spam_detection);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	dentry = binderfs_create_file(dir, "extended_error",
				      &binder_features_fops,
				      &binder_feature_extended_error);
	if (IS_ERR(dentry))
		return PTR_ERR(dentry);

	return 0;
}

static int binderfs_fill_super(struct super_block *sb, void *data, int silent)
{
	int ret;
	struct binderfs_info *info;
	struct inode *inode = NULL;
	struct binderfs_device device_info = { 0 };
	const char *name;
	size_t len;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = BINDERFS_SUPER_MAGIC;
	sb->s_op = &binderfs_super_ops;
	sb->s_time_gran = 1;
	sb->s_d_op = &binderfs_dentry_operations;

	info = kzalloc(sizeof(*info), GFP_KERNEL);
	if (!info)
		return -ENOMEM;

	info->ipc_ns = get_ipc_ns(current->nsproxy->ipc_ns);
	info->root_gid = make_kgid(sb->s_user_ns, 0);
	if (!gid_valid(info->root_gid))
		info->root_gid = current_fsgid();
	info->root_uid = make_kuid(sb->s_user_ns, 0);
	if (!uid_valid(info->root_uid))
		info->root_uid = current_fsuid();

	idr_init(&info->min_idr);
	mutex_init(&info->mutex);

	ret = binderfs_parse_mount_opts(data, &info->mount_opts);
	if (ret) {
		put_ipc_ns(info->ipc_ns);
		idr_destroy(&info->min_idr);
		kfree(info);
		return ret;
	}

	sb->s_fs_info = info;

	inode = new_inode(sb);
	if (!inode)
		return -ENOMEM;

	inode->i_ino = FIRST_INODE;
	inode->i_fop = &simple_dir_operations;
	inode->i_mode = S_IFDIR | 0755;
	inode->i_mtime = inode->i_atime = inode->i_ctime = CURRENT_TIME;
	inode->i_op = &binderfs_dir_inode_operations;
	set_nlink(inode, 2);

	sb->s_root = d_make_root(inode);
	if (!sb->s_root)
		return -ENOMEM;

	ret = binderfs_binder_ctl_create(sb);
	if (ret)
		return ret;

	name = binder_devices_param;
	for (len = strcspn(name, ","); len > 0; len = strcspn(name, ",")) {
		if (len > BINDERFS_MAX_NAME)
			return -E2BIG;
		strscpy(device_info.name, name, len + 1);
		ret = binderfs_new_device(info, &device_info,
					  info->root_uid, info->root_gid);
		if (ret < 0)
			return ret;
		name += len;
		if (*name == ',')
			name++;
	}

	if (info->mount_opts.stats_mode == STATS_GLOBAL) {
		ret = init_binder_logs(sb);
		if (ret)
			return ret;
	}

	return init_binder_features(sb);
}

static struct dentry *binderfs_mount(struct file_system_type *fs_type,
				     int flags, const char *dev_name,
				     void *data)
{
	return mount_nodev(fs_type, flags, data, binderfs_fill_super);
}

static struct file_system_type binder_fs_type = {
	.name		= "binder",
	.mount		= binderfs_mount,
	.kill_sb	= kill_litter_super,
	.fs_flags	= FS_USERNS_MOUNT,
};

int __init init_binderfs(void)
{
	int ret;

	BUILD_BUG_ON(INODE_OFFSET <= SECOND_INODE);

	/* Verify that the default binderfs device names are valid. */
	if (strnlen(binder_devices_param, BINDERFS_MAX_NAME + 1) >
	    BINDERFS_MAX_NAME)
		return -E2BIG;

	/* Allocate new major number for binderfs. */
	ret = alloc_chrdev_region(&binderfs_dev, 0, BINDERFS_MAX_MINOR,
				  "binder");
	if (ret)
		return ret;

	ret = register_filesystem(&binder_fs_type);
	if (ret) {
		unregister_chrdev_region(binderfs_dev, BINDERFS_MAX_MINOR);
		return ret;
	}

	return ret;
}
