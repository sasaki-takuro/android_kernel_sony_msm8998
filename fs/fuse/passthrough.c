// SPDX-License-Identifier: GPL-2.0
/*
 * FUSE passthrough to backing file (Android GKI V2 API).
 *
 * Copyright (c) 2020 Google LLC
 * Based on Android Common Kernel (GKI) FUSE passthrough (Alessio Balsini, Google LLC).
 */

#include "fuse_i.h"

#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fs_stack.h>
#include <linux/fsnotify.h>
#include <linux/idr.h>
#include <linux/slab.h>
#include <linux/uio.h>

ssize_t fuse_passthrough_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *fuse_filp = iocb->ki_filp;
	struct fuse_file *ff = fuse_filp->private_data;
	struct file *passthrough_filp = ff->passthrough.filp;
	struct inode *fuse_inode = file_inode(fuse_filp);
	struct inode *passthrough_inode = file_inode(passthrough_filp);
	const struct cred *old_cred;
	struct kiocb lower_iocb;
	ssize_t ret;

	if (!iov_iter_count(to))
		return 0;

	if (!passthrough_filp->f_op->read_iter)
		return -EIO;

	init_sync_kiocb(&lower_iocb, passthrough_filp);
	lower_iocb.ki_pos = iocb->ki_pos;
	lower_iocb.ki_flags |= iocb->ki_flags & IOCB_NOWAIT;

	get_file(passthrough_filp);
	old_cred = override_creds(ff->passthrough.cred);
	ret = passthrough_filp->f_op->read_iter(&lower_iocb, to);
	revert_creds(old_cred);
	WARN_ON_ONCE(ret == -EIOCBQUEUED);

	if (ret > 0)
		iocb->ki_pos = lower_iocb.ki_pos;
	if (ret >= 0)
		fsstack_copy_attr_atime(fuse_inode, passthrough_inode);

	fput(passthrough_filp);

	return ret;
}

ssize_t fuse_passthrough_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *fuse_filp = iocb->ki_filp;
	struct fuse_file *ff = fuse_filp->private_data;
	struct file *passthrough_filp = ff->passthrough.filp;
	struct inode *fuse_inode = file_inode(fuse_filp);
	struct inode *passthrough_inode = file_inode(passthrough_filp);
	struct fuse_conn *fc = ff->fc;
	const struct cred *old_cred;
	struct kiocb lower_iocb;
	ssize_t ret;

	if (!iov_iter_count(from))
		return 0;

	if (!passthrough_filp->f_op->write_iter)
		return -EIO;

	init_sync_kiocb(&lower_iocb, passthrough_filp);
	lower_iocb.ki_pos = iocb->ki_pos;
	lower_iocb.ki_flags |= iocb->ki_flags & (IOCB_APPEND | IOCB_NOWAIT);

	get_file(passthrough_filp);
	file_start_write(passthrough_filp);
	inode_lock(fuse_inode);

	old_cred = override_creds(ff->passthrough.cred);
	ret = passthrough_filp->f_op->write_iter(&lower_iocb, from);
	revert_creds(old_cred);
	WARN_ON_ONCE(ret == -EIOCBQUEUED);

	if (ret > 0) {
		iocb->ki_pos = lower_iocb.ki_pos;
		spin_lock(&fc->lock);
		get_fuse_inode(fuse_inode)->attr_version = ++fc->attr_version;
		fsstack_copy_inode_size(fuse_inode, passthrough_inode);
		spin_unlock(&fc->lock);
		fsstack_copy_attr_times(fuse_inode, passthrough_inode);
	}

	inode_unlock(fuse_inode);
	file_end_write(passthrough_filp);

	if (ret > 0)
		fsnotify_modify(passthrough_filp);

	fput(passthrough_filp);

	return ret;
}

int fuse_passthrough_mmap(struct file *file, struct vm_area_struct *vma)
{
	int ret;
	const struct cred *old_cred;
	struct fuse_file *ff = file->private_data;
	struct file *passthrough_filp = ff->passthrough.filp;

	if (!passthrough_filp->f_op->mmap)
		return -ENODEV;

	if (WARN_ON(file != vma->vm_file))
		return -EIO;

	vma->vm_file = get_file(passthrough_filp);

	old_cred = override_creds(ff->passthrough.cred);
	ret = passthrough_filp->f_op->mmap(passthrough_filp, vma);
	revert_creds(old_cred);

	/*
	 * Note: stackable lower filesystems such as sdcardfs may further
	 * replace vma->vm_file on success while moving passthrough_filp into
	 * vma->vm_private_data. Do not assume vma->vm_file == passthrough_filp
	 * on success; only drop the original FUSE file reference here.
	 */
	if (ret) {
		fput(passthrough_filp);
	} else {
		file_accessed(file);
		fput(file);
	}

	return ret;
}

ssize_t fuse_passthrough_splice_read(struct file *in, loff_t *ppos,
				     struct pipe_inode_info *pipe, size_t len,
				     unsigned int flags)
{
	struct fuse_file *ff = in->private_data;
	struct file *passthrough_filp = ff->passthrough.filp;
	struct inode *fuse_inode = file_inode(in);
	struct inode *passthrough_inode = file_inode(passthrough_filp);
	const struct cred *old_cred;
	ssize_t ret;

	get_file(passthrough_filp);
	old_cred = override_creds(ff->passthrough.cred);
	if (passthrough_filp->f_op->splice_read)
		ret = passthrough_filp->f_op->splice_read(passthrough_filp,
							  ppos, pipe, len,
							  flags);
	else
		ret = default_file_splice_read(passthrough_filp, ppos, pipe,
					       len, flags);
	revert_creds(old_cred);

	if (ret >= 0)
		fsstack_copy_attr_atime(fuse_inode, passthrough_inode);

	fput(passthrough_filp);

	return ret;
}

int fuse_passthrough_open(struct fuse_dev *fud, u32 lower_fd)
{
	int res;
	struct file *passthrough_filp;
	struct fuse_conn *fc = fud->fc;
	struct inode *passthrough_inode;
	struct super_block *passthrough_sb;
	struct fuse_passthrough *passthrough;

	if (!fc->passthrough)
		return -EINVAL;

	/* Use fget() rather than fget_raw() to reject O_PATH descriptors. */
	passthrough_filp = fget(lower_fd);
	if (!passthrough_filp) {
		pr_err("FUSE: invalid file descriptor for passthrough.\n");
		return -EBADF;
	}

	if (!passthrough_filp->f_op ||
	    !passthrough_filp->f_op->read_iter ||
	    !passthrough_filp->f_op->write_iter) {
		pr_err("FUSE: passthrough file misses file operations.\n");
		res = -EBADF;
		goto err_free_file;
	}

	passthrough_inode = file_inode(passthrough_filp);
	if (!S_ISREG(passthrough_inode->i_mode)) {
		pr_err("FUSE: passthrough file is not a regular file.\n");
		res = -EINVAL;
		goto err_free_file;
	}

	passthrough_sb = passthrough_inode->i_sb;
	if (passthrough_filp->f_op == &fuse_file_operations ||
	    passthrough_sb->s_magic == FUSE_SUPER_MAGIC) {
		pr_err("FUSE: recursive passthrough is not allowed.\n");
		res = -EINVAL;
		goto err_free_file;
	}

	if (passthrough_sb->s_stack_depth + 1 > FILESYSTEM_MAX_STACK_DEPTH) {
		pr_err("FUSE: maximum fs stacking depth exceeded for passthrough\n");
		res = -EINVAL;
		goto err_free_file;
	}

	passthrough = kzalloc(sizeof(*passthrough), GFP_KERNEL);
	if (!passthrough) {
		res = -ENOMEM;
		goto err_free_file;
	}

	passthrough->filp = passthrough_filp;
	passthrough->cred = get_cred(current_cred());

	idr_preload(GFP_KERNEL);
	spin_lock(&fc->passthrough_req_lock);
	if (!READ_ONCE(fc->connected))
		res = -ENOTCONN;
	else
		res = idr_alloc(&fc->passthrough_req, passthrough, 1, 0,
				GFP_ATOMIC);
	spin_unlock(&fc->passthrough_req_lock);
	idr_preload_end();

	if (res <= 0) {
		fuse_passthrough_release(passthrough);
		kfree(passthrough);
		return res < 0 ? res : -EINVAL;
	}

	return res;

err_free_file:
	fput(passthrough_filp);
	return res;
}

int fuse_passthrough_setup(struct fuse_conn *fc, struct fuse_file *ff,
			   struct fuse_open_out *openarg)
{
	struct fuse_passthrough *passthrough;
	int passthrough_fh = openarg->passthrough_fh;

	if (!fc->passthrough)
		return -EPERM;

	/* Default case, passthrough is not requested */
	if (passthrough_fh <= 0)
		return -EINVAL;

	if (fc->no_open)
		return -EINVAL;

	spin_lock(&fc->passthrough_req_lock);
	passthrough = idr_find(&fc->passthrough_req, passthrough_fh);
	if (passthrough)
		idr_remove(&fc->passthrough_req, passthrough_fh);
	spin_unlock(&fc->passthrough_req_lock);

	if (!passthrough)
		return -EINVAL;

	ff->passthrough.filp = passthrough->filp;
	ff->passthrough.cred = passthrough->cred;
	kfree(passthrough);

	return 0;
}

void fuse_passthrough_release(struct fuse_passthrough *passthrough)
{
	if (passthrough->filp) {
		fput(passthrough->filp);
		passthrough->filp = NULL;
	}
	if (passthrough->cred) {
		put_cred(passthrough->cred);
		passthrough->cred = NULL;
	}
}

void fuse_passthrough_drain(struct fuse_conn *fc)
{
	struct fuse_passthrough *passthrough;
	int id;

	for (;;) {
		id = 0;
		spin_lock(&fc->passthrough_req_lock);
		passthrough = idr_get_next(&fc->passthrough_req, &id);
		if (passthrough)
			idr_remove(&fc->passthrough_req, id);
		spin_unlock(&fc->passthrough_req_lock);

		if (!passthrough)
			break;

		fuse_passthrough_release(passthrough);
		kfree(passthrough);
	}
}

void fuse_passthrough_cleanup(struct fuse_conn *fc)
{
	fuse_passthrough_drain(fc);
	idr_destroy(&fc->passthrough_req);
}
