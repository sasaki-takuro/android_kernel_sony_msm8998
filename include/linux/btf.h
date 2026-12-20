/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_BTF_H
#define _LINUX_BTF_H 1

#include <linux/types.h>
#include <linux/err.h>
#include <uapi/linux/btf.h>
#include <uapi/linux/bpf.h>

struct btf;
struct file_operations;

#ifdef CONFIG_BPF_SYSCALL
extern const struct file_operations btf_fops;

int btf_new_fd(const union bpf_attr *attr);
struct btf *btf_get_by_fd(int fd);
int btf_get_fd_by_id(u32 id);
int btf_get_next_id(u32 start_id, u32 *next_id);
int btf_get_info_by_fd(const struct btf *btf,
		       const union bpf_attr *attr,
		       union bpf_attr __user *uattr);
void btf_put(struct btf *btf);
u32 btf_id(const struct btf *btf);

int btf_check_type_size(const struct btf *btf, u32 type_id, u32 expected_size);
bool btf_type_is_func(const struct btf *btf, u32 type_id);
bool btf_str_valid(const struct btf *btf, u32 offset);
#else
static inline int btf_new_fd(const union bpf_attr *attr)
{
	return -EOPNOTSUPP;
}

static inline struct btf *btf_get_by_fd(int fd)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static inline int btf_get_fd_by_id(u32 id)
{
	return -EOPNOTSUPP;
}

static inline int btf_get_next_id(u32 start_id, u32 *next_id)
{
	return -EOPNOTSUPP;
}

static inline int btf_get_info_by_fd(const struct btf *btf,
				     const union bpf_attr *attr,
				     union bpf_attr __user *uattr)
{
	return -EOPNOTSUPP;
}

static inline void btf_put(struct btf *btf)
{
}

static inline u32 btf_id(const struct btf *btf)
{
	return 0;
}

static inline int btf_check_type_size(const struct btf *btf, u32 type_id,
				      u32 expected_size)
{
	return -EOPNOTSUPP;
}

static inline bool btf_type_is_func(const struct btf *btf, u32 type_id)
{
	return false;
}

static inline bool btf_str_valid(const struct btf *btf, u32 offset)
{
	return false;
}
#endif /* CONFIG_BPF_SYSCALL */

#endif /* _LINUX_BTF_H */
