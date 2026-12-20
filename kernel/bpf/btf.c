// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal BPF Type Format (BTF) loader and verifier for Linux 4.4 backport.
 * Supports BTF_KIND_INT..BTF_KIND_DATASEC (1..15) for Android NetBpfLoad/libbpf.
 */
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/capability.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/idr.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#define BTF_MAX_SIZE		(16 * 1024 * 1024)
#define BTF_MAX_NR_TYPES	BTF_MAX_TYPE
#define BTF_MAX_RESOLVE_DEPTH	32
#define BTF_MAX_REFCNT		32768
#define BTF_INFO_UNUSED_MASK	0x60ff0000U
#define BTF_INT_ENCODING_MASK	(BTF_INT_SIGNED | BTF_INT_CHAR | BTF_INT_BOOL)

struct btf {
	void *data;
	u32 data_size;
	struct btf_header hdr;
	u32 *types;
	u32 nr_types;
	const char *strings;
	atomic_t refcnt;
	u32 id;
	struct work_struct work;
};

static DEFINE_IDR(btf_idr);
static DEFINE_SPINLOCK(btf_idr_lock);

static void __user *btf_u64_to_ptr(u64 val)
{
	return (void __user *)(unsigned long)val;
}

static const struct btf_type *btf_type_by_id_raw(const struct btf *btf, u32 id)
{
	const u8 *type_sec;

	if (!id || id > btf->nr_types)
		return NULL;

	type_sec = (const u8 *)btf->data + btf->hdr.hdr_len + btf->hdr.type_off;
	return (const struct btf_type *)(type_sec + btf->types[id]);
}

static int btf_alloc_id(struct btf *btf)
{
	unsigned long flags;
	int id;

	idr_preload(GFP_KERNEL);
	spin_lock_irqsave(&btf_idr_lock, flags);
	id = idr_alloc_cyclic(&btf_idr, btf, 1, INT_MAX, GFP_ATOMIC);
	if (id > 0)
		btf->id = id;
	spin_unlock_irqrestore(&btf_idr_lock, flags);
	idr_preload_end();

	return id < 0 ? id : 0;
}

static void btf_free_id(struct btf *btf)
{
	unsigned long flags;

	spin_lock_irqsave(&btf_idr_lock, flags);
	if (btf->id) {
		idr_remove(&btf_idr, btf->id);
		btf->id = 0;
	}
	spin_unlock_irqrestore(&btf_idr_lock, flags);
}

static void btf_free_mem(struct btf *btf)
{
	kvfree(btf->types);
	kvfree(btf->data);
	kfree(btf);
}

static void btf_free_deferred(struct work_struct *work)
{
	struct btf *btf = container_of(work, struct btf, work);

	btf_free_id(btf);
	btf_free_mem(btf);
}

void btf_put(struct btf *btf)
{
	if (!btf)
		return;

	if (atomic_dec_and_test(&btf->refcnt)) {
		INIT_WORK(&btf->work, btf_free_deferred);
		schedule_work(&btf->work);
	}
}

u32 btf_id(const struct btf *btf)
{
	return btf ? btf->id : 0;
}

static struct btf *btf_inc(struct btf *btf)
{
	if (atomic_inc_return(&btf->refcnt) > BTF_MAX_REFCNT) {
		atomic_dec(&btf->refcnt);
		return ERR_PTR(-EBUSY);
	}
	return btf;
}

static struct btf *btf_inc_not_zero(struct btf *btf)
{
	int c, old;

	c = atomic_read(&btf->refcnt);
	for (;;) {
		if (unlikely(c <= 0))
			return ERR_PTR(-ENOENT);
		if (unlikely(c >= BTF_MAX_REFCNT))
			return ERR_PTR(-EBUSY);
		old = atomic_cmpxchg(&btf->refcnt, c, c + 1);
		if (likely(old == c))
			return btf;
		c = old;
	}
}

static int btf_release(struct inode *inode, struct file *filp)
{
	btf_put(filp->private_data);
	return 0;
}

const struct file_operations btf_fops = {
	.release = btf_release,
};

struct btf *btf_get_by_fd(int fd)
{
	struct fd f = fdget(fd);
	struct btf *btf;

	if (!f.file)
		return ERR_PTR(-EBADF);

	if (f.file->f_op != &btf_fops) {
		fdput(f);
		return ERR_PTR(-EINVAL);
	}

	btf = btf_inc(f.file->private_data);
	fdput(f);
	return btf;
}

int btf_get_fd_by_id(u32 id)
{
	unsigned long flags;
	struct btf *btf;
	int fd;

	if (!id || id > INT_MAX)
		return -ENOENT;

	spin_lock_irqsave(&btf_idr_lock, flags);
	btf = idr_find(&btf_idr, id);
	if (btf)
		btf = btf_inc_not_zero(btf);
	else
		btf = ERR_PTR(-ENOENT);
	spin_unlock_irqrestore(&btf_idr_lock, flags);

	if (IS_ERR(btf))
		return PTR_ERR(btf);

	fd = anon_inode_getfd("bpf-btf", &btf_fops, btf, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		btf_put(btf);

	return fd;
}

int btf_get_next_id(u32 start_id, u32 *next_id)
{
	unsigned long flags;
	int id;
	int err = 0;

	if (start_id >= INT_MAX)
		return -ENOENT;

	id = (int)start_id + 1;
	spin_lock_irqsave(&btf_idr_lock, flags);
	if (!idr_get_next(&btf_idr, &id))
		err = -ENOENT;
	spin_unlock_irqrestore(&btf_idr_lock, flags);

	if (!err)
		*next_id = (u32)id;

	return err;
}

static int btf_check_uarg_tail_zero(void __user *uaddr, size_t expected_size,
				    size_t actual_size)
{
	unsigned char __user *addr;
	unsigned char __user *end;
	unsigned char val;
	int err;

	if (actual_size <= expected_size)
		return 0;

	addr = (unsigned char __user *)uaddr + expected_size;
	end = (unsigned char __user *)uaddr + actual_size;
	for (; addr < end; addr++) {
		err = get_user(val, addr);
		if (err)
			return err;
		if (val)
			return -E2BIG;
	}
	return 0;
}

int btf_get_info_by_fd(const struct btf *btf,
		       const union bpf_attr *attr,
		       union bpf_attr __user *uattr)
{
	struct bpf_btf_info __user *uinfo = btf_u64_to_ptr(attr->info.info);
	struct bpf_btf_info info = {};
	u32 info_len = attr->info.info_len;
	void __user *ubtf;
	char __user *uname;
	u32 ubtf_size;
	u32 uname_len;
	u32 ulen;
	int err;

	if (info_len > PAGE_SIZE)
		return -E2BIG;

	err = btf_check_uarg_tail_zero(uinfo, sizeof(info), info_len);
	if (err)
		return err;

	ulen = min_t(u32, sizeof(info), info_len);
	if (ulen && copy_from_user(&info, uinfo, ulen))
		return -EFAULT;

	ubtf = btf_u64_to_ptr(info.btf);
	ubtf_size = info.btf_size;
	uname = btf_u64_to_ptr(info.name);
	uname_len = info.name_len;

	if ((ubtf_size && !ubtf) || (uname_len && !uname))
		return -EINVAL;

	info.id = btf->id;
	info.btf_size = btf->data_size;
	info.name_len = 0;
	info.kernel_btf = 0;

	if (ubtf && ubtf_size) {
		u32 copy_len = min_t(u32, ubtf_size, btf->data_size);

		if (copy_to_user(ubtf, btf->data, copy_len))
			return -EFAULT;
	}

	if (uname && uname_len) {
		char nul = '\0';

		if (put_user(nul, uname))
			return -EFAULT;
	}

	if (ulen && copy_to_user(uinfo, &info, ulen))
		return -EFAULT;

	if (put_user(ulen, &uattr->info.info_len))
		return -EFAULT;

	return 0;
}

static void btf_write_log(const union bpf_attr *attr, const char *msg)
{
	char __user *ubuf;
	size_t copy_len;
	char nul = '\0';

	if (!attr->btf_log_level || !attr->btf_log_buf || !attr->btf_log_size)
		return;

	ubuf = btf_u64_to_ptr(attr->btf_log_buf);
	copy_len = min_t(size_t, strlen(msg), attr->btf_log_size - 1);
	if (copy_len && copy_to_user(ubuf, msg, copy_len))
		return;
	(void)put_user(nul, ubuf + copy_len);
}

static int btf_parse_hdr(struct btf *btf, const char **err_msg)
{
	const struct btf_header *hdr = btf->data;
	u32 meta_left, type_end, str_end;

	if (btf->data_size < sizeof(*hdr)) {
		*err_msg = "BTF header truncated";
		return -EINVAL;
	}

	btf->hdr = *hdr;

	if (btf->hdr.magic != BTF_MAGIC) {
		*err_msg = "Invalid BTF magic";
		return -EINVAL;
	}

	if (btf->hdr.version != BTF_VERSION) {
		*err_msg = "Unsupported BTF version";
		return -ENOTSUPP;
	}

	if (btf->hdr.flags != 0) {
		*err_msg = "Unsupported BTF flags";
		return -ENOTSUPP;
	}

	if (btf->hdr.hdr_len < sizeof(*hdr) || btf->hdr.hdr_len > btf->data_size) {
		*err_msg = "Invalid BTF hdr_len";
		return -EINVAL;
	}

	if (btf->hdr.hdr_len > sizeof(*hdr) &&
	    memchr_inv((const u8 *)btf->data + sizeof(*hdr), 0,
		       btf->hdr.hdr_len - sizeof(*hdr))) {
		*err_msg = "Non-zero trailing BTF header bytes";
		return -E2BIG;
	}

	meta_left = btf->data_size - btf->hdr.hdr_len;

	if ((btf->hdr.type_off & 3) || (btf->hdr.type_len & 3)) {
		*err_msg = "Unaligned BTF type section";
		return -EINVAL;
	}

	if (check_add_overflow(btf->hdr.type_off, btf->hdr.type_len, &type_end) ||
	    type_end > meta_left) {
		*err_msg = "Invalid BTF type section bounds";
		return -EINVAL;
	}

	if (!btf->hdr.str_len || btf->hdr.str_len > BTF_MAX_NAME_OFFSET + 1 ||
	    check_add_overflow(btf->hdr.str_off, btf->hdr.str_len, &str_end) ||
	    str_end > meta_left) {
		*err_msg = "Invalid BTF string section bounds";
		return -EINVAL;
	}

	if (btf->hdr.type_len &&
	    !(type_end <= btf->hdr.str_off || str_end <= btf->hdr.type_off)) {
		*err_msg = "Overlapping BTF type and string sections";
		return -EINVAL;
	}

	return 0;
}

static int btf_parse_str_sec(struct btf *btf, const char **err_msg)
{
	const char *str_sec;

	str_sec = (const char *)btf->data + btf->hdr.hdr_len + btf->hdr.str_off;
	if (str_sec[0] != '\0' || str_sec[btf->hdr.str_len - 1] != '\0') {
		*err_msg = "Invalid BTF string section NUL termination";
		return -EINVAL;
	}

	btf->strings = str_sec;
	return 0;
}

static int btf_type_extra_size(const struct btf_type *t, u32 rem_bytes,
			       u32 *extra_out, const char **err_msg)
{
	u32 kind = BTF_INFO_KIND(t->info);
	u32 vlen = BTF_INFO_VLEN(t->info);
	u32 kflag = BTF_INFO_KFLAG(t->info);
	u64 extra = 0;

	if (t->info & BTF_INFO_UNUSED_MASK) {
		*err_msg = "Non-zero unused bits in btf_type.info";
		return -EINVAL;
	}

	switch (kind) {
	case BTF_KIND_INT: {
		u32 int_data, encoding, boff, bits;

		if (vlen || kflag) {
			*err_msg = "Invalid INT vlen/kflag";
			return -EINVAL;
		}
		extra = sizeof(u32);
		if (extra > rem_bytes) {
			*err_msg = "Truncated INT payload";
			return -EINVAL;
		}
		int_data = *(const u32 *)(t + 1);
		if (int_data & 0xf0000000U) {
			*err_msg = "Invalid INT reserved bits";
			return -EINVAL;
		}
		encoding = BTF_INT_ENCODING(int_data);
		if (encoding & ~BTF_INT_ENCODING_MASK) {
			*err_msg = "Invalid INT encoding";
			return -EINVAL;
		}
		bits = BTF_INT_BITS(int_data);
		boff = BTF_INT_OFFSET(int_data);
		if (!t->size || t->size > 16 || !bits || bits > 128 ||
		    boff + bits > t->size * 8) {
			*err_msg = "Invalid INT size/bits/offset";
			return -EINVAL;
		}
		break;
	}
	case BTF_KIND_PTR:
	case BTF_KIND_TYPEDEF:
	case BTF_KIND_VOLATILE:
	case BTF_KIND_CONST:
	case BTF_KIND_RESTRICT:
		if (vlen || kflag) {
			*err_msg = "Invalid modifier/ptr vlen/kflag";
			return -EINVAL;
		}
		extra = 0;
		break;
	case BTF_KIND_FWD:
		if (vlen) {
			*err_msg = "Invalid FWD vlen";
			return -EINVAL;
		}
		extra = 0;
		break;
	case BTF_KIND_ARRAY:
		if (vlen || kflag) {
			*err_msg = "Invalid ARRAY vlen/kflag";
			return -EINVAL;
		}
		extra = sizeof(struct btf_array);
		break;
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
		extra = (u64)vlen * sizeof(struct btf_member);
		break;
	case BTF_KIND_ENUM:
		if (t->size != 1 && t->size != 2 &&
		    t->size != 4 && t->size != 8) {
			*err_msg = "Invalid ENUM size";
			return -EINVAL;
		}
		extra = (u64)vlen * sizeof(struct btf_enum);
		break;
	case BTF_KIND_FUNC:
		if (kflag || vlen > BTF_FUNC_EXTERN) {
			*err_msg = "Invalid FUNC kflag/linkage";
			return -EINVAL;
		}
		extra = 0;
		break;
	case BTF_KIND_FUNC_PROTO:
		if (kflag) {
			*err_msg = "Invalid FUNC_PROTO kflag";
			return -EINVAL;
		}
		extra = (u64)vlen * sizeof(struct btf_param);
		break;
	case BTF_KIND_VAR: {
		const struct btf_var *var;

		if (vlen || kflag) {
			*err_msg = "Invalid VAR vlen/kflag";
			return -EINVAL;
		}
		extra = sizeof(struct btf_var);
		if (extra > rem_bytes) {
			*err_msg = "Truncated VAR payload";
			return -EINVAL;
		}
		var = (const struct btf_var *)(t + 1);
		if (var->linkage > BTF_VAR_GLOBAL_EXTERN) {
			*err_msg = "Invalid VAR linkage";
			return -EINVAL;
		}
		break;
	}
	case BTF_KIND_DATASEC:
		if (kflag) {
			*err_msg = "Invalid DATASEC kflag";
			return -EINVAL;
		}
		extra = (u64)vlen * sizeof(struct btf_var_secinfo);
		break;
	default:
		*err_msg = "Unsupported BTF kind";
		return -EINVAL;
	}

	if (extra > rem_bytes) {
		*err_msg = "Truncated BTF type payload";
		return -EINVAL;
	}

	*extra_out = (u32)extra;
	return 0;
}

static int btf_parse_type_sec(struct btf *btf, const char **err_msg)
{
	const u8 *type_sec = (const u8 *)btf->data + btf->hdr.hdr_len +
			     btf->hdr.type_off;
	u32 type_len = btf->hdr.type_len;
	u32 str_len = btf->hdr.str_len;
	u32 off = 0, nr_types = 0;
	u32 extra, id;
	size_t tbl_sz;
	int err;

	/* Pass 1: validate type records and count total types */
	while (off < type_len) {
		const struct btf_type *t;
		u32 rem;

		if (type_len - off < sizeof(*t)) {
			*err_msg = "Truncated btf_type header";
			return -EINVAL;
		}

		t = (const struct btf_type *)(type_sec + off);
		if (t->name_off >= str_len) {
			*err_msg = "Invalid btf_type.name_off";
			return -EINVAL;
		}

		rem = type_len - off - sizeof(*t);
		err = btf_type_extra_size(t, rem, &extra, err_msg);
		if (err)
			return err;

		nr_types++;
		if (nr_types > BTF_MAX_NR_TYPES) {
			*err_msg = "Too many BTF types";
			return -E2BIG;
		}

		off += sizeof(*t) + extra;
	}

	btf->nr_types = nr_types;
	if (!nr_types)
		return 0;

	if (check_mul_overflow((size_t)nr_types + 1, sizeof(u32), &tbl_sz)) {
		*err_msg = "BTF type index overflow";
		return -E2BIG;
	}

	btf->types = bpf_map_area_alloc(tbl_sz);
	if (!btf->types) {
		*err_msg = "Failed to allocate BTF type table";
		return -ENOMEM;
	}

	/* Pass 2: record byte offsets for O(1) lookup by type_id */
	off = 0;
	id = 1;
	while (off < type_len) {
		const struct btf_type *t = (const struct btf_type *)(type_sec + off);
		u32 rem = type_len - off - sizeof(*t);

		btf->types[id++] = off;
		err = btf_type_extra_size(t, rem, &extra, err_msg);
		if (err)
			return err;
		off += sizeof(*t) + extra;
	}

	/* Pass 3: validate cross-type references and nested string offsets */
	for (id = 1; id <= nr_types; id++) {
		const struct btf_type *t = btf_type_by_id_raw(btf, id);
		u32 kind = BTF_INFO_KIND(t->info);
		u32 vlen = BTF_INFO_VLEN(t->info);
		u32 i;

		switch (kind) {
		case BTF_KIND_PTR:
		case BTF_KIND_TYPEDEF:
		case BTF_KIND_VOLATILE:
		case BTF_KIND_CONST:
		case BTF_KIND_RESTRICT:
			if (t->type > nr_types) {
				*err_msg = "Invalid modifier/ptr target type";
				return -EINVAL;
			}
			break;
		case BTF_KIND_ARRAY: {
			const struct btf_array *arr = (const struct btf_array *)(t + 1);

			if (!arr->type || arr->type > nr_types ||
			    !arr->index_type || arr->index_type > nr_types) {
				*err_msg = "Invalid ARRAY elem/index type";
				return -EINVAL;
			}
			break;
		}
		case BTF_KIND_STRUCT:
		case BTF_KIND_UNION: {
			const struct btf_member *m = (const struct btf_member *)(t + 1);

			for (i = 0; i < vlen; i++, m++) {
				if (m->name_off >= str_len ||
				    !m->type || m->type > nr_types) {
					*err_msg = "Invalid STRUCT/UNION member";
					return -EINVAL;
				}
			}
			break;
		}
		case BTF_KIND_ENUM: {
			const struct btf_enum *e = (const struct btf_enum *)(t + 1);

			for (i = 0; i < vlen; i++, e++) {
				if (e->name_off >= str_len) {
					*err_msg = "Invalid ENUM member name_off";
					return -EINVAL;
				}
			}
			break;
		}
		case BTF_KIND_FUNC: {
			const struct btf_type *proto = btf_type_by_id_raw(btf, t->type);

			if (!proto || BTF_INFO_KIND(proto->info) != BTF_KIND_FUNC_PROTO) {
				*err_msg = "FUNC target is not FUNC_PROTO";
				return -EINVAL;
			}
			break;
		}
		case BTF_KIND_FUNC_PROTO: {
			const struct btf_param *p = (const struct btf_param *)(t + 1);

			if (t->type > nr_types) {
				*err_msg = "Invalid FUNC_PROTO return type";
				return -EINVAL;
			}
			for (i = 0; i < vlen; i++, p++) {
				if (p->name_off >= str_len || p->type > nr_types) {
					*err_msg = "Invalid FUNC_PROTO param";
					return -EINVAL;
				}
			}
			break;
		}
		case BTF_KIND_VAR:
			if (!t->type || t->type > nr_types) {
				*err_msg = "Invalid VAR target type";
				return -EINVAL;
			}
			break;
		case BTF_KIND_DATASEC: {
			const struct btf_var_secinfo *vsi =
				(const struct btf_var_secinfo *)(t + 1);

			for (i = 0; i < vlen; i++, vsi++) {
				const struct btf_type *vt =
					btf_type_by_id_raw(btf, vsi->type);

				if (!vt || BTF_INFO_KIND(vt->info) != BTF_KIND_VAR) {
					*err_msg = "DATASEC entry is not VAR";
					return -EINVAL;
				}
			}
			break;
		}
		default:
			break;
		}
	}

	return 0;
}

int btf_check_type_size(const struct btf *btf, u32 type_id, u32 expected_size)
{
	u64 nelems = 1;
	u64 total;
	u32 depth;

	if (!btf || !type_id)
		return -EINVAL;

	for (depth = 0; depth < BTF_MAX_RESOLVE_DEPTH; depth++) {
		const struct btf_type *t = btf_type_by_id_raw(btf, type_id);
		u32 kind;

		if (!t)
			return -EINVAL;

		kind = BTF_INFO_KIND(t->info);
		switch (kind) {
		case BTF_KIND_INT:
		case BTF_KIND_STRUCT:
		case BTF_KIND_UNION:
		case BTF_KIND_ENUM:
			if (check_mul_overflow(nelems, (u64)t->size, &total) ||
			    total > U32_MAX)
				return -EINVAL;
			return (u32)total == expected_size ? 0 : -EINVAL;
		case BTF_KIND_DATASEC:
			if (nelems != 1)
				return -EINVAL;
			return t->size == expected_size ? 0 : -EINVAL;
		case BTF_KIND_PTR:
			if (check_mul_overflow(nelems, (u64)sizeof(void *), &total) ||
			    total > U32_MAX)
				return -EINVAL;
			return (u32)total == expected_size ? 0 : -EINVAL;
		case BTF_KIND_ARRAY: {
			const struct btf_array *arr =
				(const struct btf_array *)(t + 1);

			if (check_mul_overflow(nelems, (u64)arr->nelems, &nelems))
				return -EINVAL;
			type_id = arr->type;
			break;
		}
		case BTF_KIND_TYPEDEF:
		case BTF_KIND_VOLATILE:
		case BTF_KIND_CONST:
		case BTF_KIND_RESTRICT:
			type_id = t->type;
			break;
		default:
			return -EINVAL;
		}
	}

	return -ELOOP;
}

bool btf_type_is_func(const struct btf *btf, u32 type_id)
{
	const struct btf_type *t = btf_type_by_id_raw(btf, type_id);

	return t && BTF_INFO_KIND(t->info) == BTF_KIND_FUNC;
}

bool btf_str_valid(const struct btf *btf, u32 offset)
{
	return btf && offset < btf->hdr.str_len;
}

int btf_new_fd(const union bpf_attr *attr)
{
	const char *err_msg = "BTF validation failed";
	struct btf *btf;
	int err, fd;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (attr->btf_log_level || attr->btf_log_buf || attr->btf_log_size) {
		if (!attr->btf_log_level || !attr->btf_log_buf ||
		    !attr->btf_log_size || (attr->btf_log_level & ~7U))
			return -EINVAL;
	}

	if (!attr->btf || !attr->btf_size || attr->btf_size > BTF_MAX_SIZE) {
		btf_write_log(attr, "Invalid BTF buffer or size");
		return -EINVAL;
	}

	btf = kzalloc(sizeof(*btf), GFP_KERNEL);
	if (!btf)
		return -ENOMEM;

	btf->data = bpf_map_area_alloc(attr->btf_size);
	if (!btf->data) {
		err = -ENOMEM;
		goto err_free;
	}
	btf->data_size = attr->btf_size;

	if (copy_from_user(btf->data, btf_u64_to_ptr(attr->btf), attr->btf_size)) {
		err = -EFAULT;
		goto err_free;
	}

	err = btf_parse_hdr(btf, &err_msg);
	if (err)
		goto err_log;

	err = btf_parse_str_sec(btf, &err_msg);
	if (err)
		goto err_log;

	err = btf_parse_type_sec(btf, &err_msg);
	if (err)
		goto err_log;

	atomic_set(&btf->refcnt, 1);

	err = btf_alloc_id(btf);
	if (err)
		goto err_free;

	fd = anon_inode_getfd("bpf-btf", &btf_fops, btf, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		btf_free_id(btf);
		btf_put(btf);
		return fd;
	}

	btf_write_log(attr, "");
	return fd;

err_log:
	btf_write_log(attr, err_msg);
err_free:
	btf_free_mem(btf);
	return err;
}
