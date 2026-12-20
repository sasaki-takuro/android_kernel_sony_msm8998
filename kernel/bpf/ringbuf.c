// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/err.h>
#include <linux/irq_work.h>
#include <linux/slab.h>
#include <linux/filter.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/poll.h>
#include <linux/uaccess.h>
#include <linux/log2.h>
#include <asm/barrier.h>

#define RINGBUF_CREATE_FLAG_MASK (BPF_F_NUMA_NODE | BPF_F_RDONLY_PROG | BPF_F_WRONLY_PROG)

/* non-UAPI internal defines */
#define RINGBUF_MAX_RECORD_SZ (UINT_MAX / 4)
#define RINGBUF_PGOFF		1
#define RINGBUF_POS_PAGES	2
#define RINGBUF_META_PAGES	(RINGBUF_PGOFF + RINGBUF_POS_PAGES)

struct bpf_ringbuf_hdr {
	u32 len;
	u32 pg_off;
};

struct bpf_ringbuf {
	wait_queue_head_t waitq;
	struct irq_work work;
	u64 mask;
	struct page **pages;
	int nr_pages;
	int nr_data_pages;
	unsigned long *consumer_pos;
	unsigned long *producer_pos;
	void *data;
	spinlock_t spinlock ____cacheline_aligned_in_smp;
};

struct bpf_ringbuf_map {
	struct bpf_map map;
	struct bpf_ringbuf *rb;
};

static void bpf_ringbuf_notify(struct irq_work *work)
{
	struct bpf_ringbuf *rb = container_of(work, struct bpf_ringbuf, work);

	wake_up_all(&rb->waitq);
}

static struct bpf_ringbuf *bpf_ringbuf_area_alloc(size_t data_sz, int numa_node)
{
	const gfp_t flags = GFP_KERNEL | __GFP_ZERO | __GFP_NOWARN;
	int nr_data_pages = data_sz >> PAGE_SHIFT;
	int nr_meta_pages = RINGBUF_META_PAGES; /* rb + consumer + producer */
	int nr_pages = nr_meta_pages + nr_data_pages;
	int nr_vmap_pages = nr_meta_pages + 2 * nr_data_pages;
	struct page **pages, **vmap_pages, *page;
	struct bpf_ringbuf *rb;
	int i;

	BUILD_BUG_ON(sizeof(*rb) > PAGE_SIZE);

	pages = kzalloc_node(nr_pages * sizeof(*pages), GFP_KERNEL, numa_node);
	if (!pages)
		return NULL;

	vmap_pages = kzalloc_node(nr_vmap_pages * sizeof(*vmap_pages),
				  GFP_KERNEL, numa_node);
	if (!vmap_pages) {
		kfree(pages);
		return NULL;
	}

	for (i = 0; i < nr_pages; i++) {
		page = alloc_pages_node(numa_node, flags, 0);
		if (!page) {
			while (--i >= 0)
				__free_page(pages[i]);
			kfree(vmap_pages);
			kfree(pages);
			return NULL;
		}
		pages[i] = page;
	}

	/* Map struct bpf_ringbuf (0), consumer (1), producer (2),
	 * and data pages twice (3..2+2*N).
	 */
	for (i = 0; i < nr_meta_pages; i++)
		vmap_pages[i] = pages[i];
	for (i = 0; i < nr_data_pages; i++) {
		vmap_pages[nr_meta_pages + i] = pages[nr_meta_pages + i];
		vmap_pages[nr_meta_pages + nr_data_pages + i] =
			pages[nr_meta_pages + i];
	}

	rb = vmap(vmap_pages, nr_vmap_pages, VM_MAP, PAGE_KERNEL);
	kfree(vmap_pages);
	if (!rb) {
		for (i = 0; i < nr_pages; i++)
			__free_page(pages[i]);
		kfree(pages);
		return NULL;
	}

	rb->pages = pages;
	rb->nr_pages = nr_pages;
	rb->nr_data_pages = nr_data_pages;
	rb->consumer_pos = (unsigned long *)((void *)rb + RINGBUF_PGOFF * PAGE_SIZE);
	rb->producer_pos = (unsigned long *)((void *)rb + (RINGBUF_PGOFF + 1) * PAGE_SIZE);
	rb->data = (void *)rb + RINGBUF_META_PAGES * PAGE_SIZE;
	rb->mask = data_sz - 1;

	init_waitqueue_head(&rb->waitq);
	init_irq_work(&rb->work, bpf_ringbuf_notify);
	spin_lock_init(&rb->spinlock);

	return rb;
}

static void bpf_ringbuf_free(struct bpf_ringbuf *rb)
{
	struct page **pages;
	int nr_pages, i;

	if (!rb)
		return;

	irq_work_sync(&rb->work);

	pages = rb->pages;
	nr_pages = rb->nr_pages;

	vunmap(rb);

	if (pages) {
		for (i = 0; i < nr_pages; i++) {
			if (pages[i])
				__free_page(pages[i]);
		}
		kfree(pages);
	}
}

static struct bpf_map *ringbuf_map_alloc(union bpf_attr *attr)
{
	struct bpf_ringbuf_map *rb_map;
	u64 cost;
	int err;

	if (attr->map_flags & ~RINGBUF_CREATE_FLAG_MASK)
		return ERR_PTR(-EINVAL);

	if (attr->key_size || attr->value_size ||
	    !is_power_of_2(attr->max_entries) ||
	    !PAGE_ALIGNED(attr->max_entries))
		return ERR_PTR(-EINVAL);

#ifdef CONFIG_64BIT
	if (attr->max_entries > RINGBUF_MAX_RECORD_SZ)
		return ERR_PTR(-E2BIG);
#else
	if (attr->max_entries > (1UL << 29))
		return ERR_PTR(-E2BIG);
#endif

	rb_map = kzalloc(sizeof(*rb_map), GFP_USER);
	if (!rb_map)
		return ERR_PTR(-ENOMEM);

	rb_map->map.map_type = attr->map_type;
	rb_map->map.key_size = attr->key_size;
	rb_map->map.value_size = attr->value_size;
	rb_map->map.max_entries = attr->max_entries;
	rb_map->map.map_flags = attr->map_flags;

	cost = sizeof(struct bpf_ringbuf_map) +
	       attr->max_entries + RINGBUF_META_PAGES * PAGE_SIZE;
	rb_map->map.pages = round_up(cost, PAGE_SIZE) >> PAGE_SHIFT;

	rb_map->rb = bpf_ringbuf_area_alloc(attr->max_entries, NUMA_NO_NODE);
	if (!rb_map->rb) {
		err = -ENOMEM;
		goto err_free_map;
	}

	return &rb_map->map;

err_free_map:
	kfree(rb_map);
	return ERR_PTR(err);
}

static void ringbuf_map_free(struct bpf_map *map)
{
	struct bpf_ringbuf_map *rb_map;

	rb_map = container_of(map, struct bpf_ringbuf_map, map);
	bpf_ringbuf_free(rb_map->rb);
	kfree(rb_map);
}

static void *ringbuf_map_lookup_elem(struct bpf_map *map, void *key)
{
	return ERR_PTR(-ENOTSUPP);
}

static int ringbuf_map_update_elem(struct bpf_map *map, void *key, void *value,
				   u64 flags)
{
	return -ENOTSUPP;
}

static int ringbuf_map_delete_elem(struct bpf_map *map, void *key)
{
	return -ENOTSUPP;
}

static int ringbuf_map_get_next_key(struct bpf_map *map, void *key,
				    void *next_key)
{
	return -ENOTSUPP;
}

static int ringbuf_map_mmap(struct bpf_map *map, struct vm_area_struct *vma)
{
	struct bpf_ringbuf_map *rb_map;
	struct bpf_ringbuf *rb;
	unsigned long nr_vma_pages, max_vma_pages, pgoff, addr;
	unsigned long i;
	int err;

	rb_map = container_of(map, struct bpf_ringbuf_map, map);
	rb = rb_map->rb;

	if (vma->vm_flags & VM_WRITE) {
		/* Allow writable mapping for the consumer page (pgoff 0, 1 page) only */
		if (vma->vm_pgoff != 0 || vma_pages(vma) != 1)
			return -EPERM;
	} else {
		vma->vm_flags &= ~VM_MAYWRITE;
	}

	nr_vma_pages = vma_pages(vma);
	max_vma_pages = RINGBUF_POS_PAGES + 2 * (unsigned long)rb->nr_data_pages;
	if (vma->vm_pgoff >= max_vma_pages ||
	    nr_vma_pages > max_vma_pages - vma->vm_pgoff)
		return -EINVAL;

	vma->vm_flags |= VM_DONTEXPAND | VM_DONTDUMP;

	addr = vma->vm_start;
	for (i = 0; i < nr_vma_pages; i++, addr += PAGE_SIZE) {
		struct page *page;

		pgoff = vma->vm_pgoff + i;
		if (pgoff < RINGBUF_POS_PAGES) {
			page = rb->pages[RINGBUF_PGOFF + pgoff];
		} else {
			unsigned long data_idx =
				(pgoff - RINGBUF_POS_PAGES) % rb->nr_data_pages;

			page = rb->pages[RINGBUF_META_PAGES + data_idx];
		}

		err = vm_insert_page(vma, addr, page);
		if (err)
			return err;
	}

	return 0;
}

static unsigned int ringbuf_map_poll(struct bpf_map *map, struct file *filp,
				     struct poll_table_struct *pts)
{
	struct bpf_ringbuf_map *rb_map;
	struct bpf_ringbuf *rb;
	unsigned long cons_pos, prod_pos;

	rb_map = container_of(map, struct bpf_ringbuf_map, map);
	rb = rb_map->rb;

	poll_wait(filp, &rb->waitq, pts);

	cons_pos = smp_load_acquire(rb->consumer_pos);
	prod_pos = smp_load_acquire(rb->producer_pos);
	if (cons_pos != prod_pos)
		return POLLIN | POLLRDNORM;

	return 0;
}

static const struct bpf_map_ops ringbuf_map_ops = {
	.map_alloc = ringbuf_map_alloc,
	.map_free = ringbuf_map_free,
	.map_lookup_elem = ringbuf_map_lookup_elem,
	.map_update_elem = ringbuf_map_update_elem,
	.map_delete_elem = ringbuf_map_delete_elem,
	.map_get_next_key = ringbuf_map_get_next_key,
	.map_mmap = ringbuf_map_mmap,
	.map_poll = ringbuf_map_poll,
};

static struct bpf_map_type_list ringbuf_map_type __read_mostly = {
	.ops = &ringbuf_map_ops,
	.type = BPF_MAP_TYPE_RINGBUF,
};

static int __init register_ringbuf_map(void)
{
	bpf_register_map_type(&ringbuf_map_type);
	return 0;
}
late_initcall(register_ringbuf_map);

/* Given pointer to ring buffer record metadata and struct bpf_ringbuf itself,
 * calculate offset from record metadata to ring buffer in pages, rounded
 * down. This page offset is stored as part of record metadata and allows to
 * restore struct bpf_ringbuf * from record pointer. This page offset is
 * stored in offset 4 of record metadata header.
 */
static unsigned long bpf_ringbuf_rec_pg_off(struct bpf_ringbuf *rb,
					    struct bpf_ringbuf_hdr *hdr)
{
	return ((unsigned long)hdr & PAGE_MASK) - (unsigned long)rb;
}

/* Given pointer to ring buffer record header, restore pointer to struct
 * bpf_ringbuf itself by using page offset stored at offset 4.
 */
static struct bpf_ringbuf *
bpf_ringbuf_restore_from_rec(struct bpf_ringbuf_hdr *hdr)
{
	unsigned long addr = (unsigned long)(void *)hdr;
	unsigned long off = (unsigned long)hdr->pg_off << PAGE_SHIFT;

	return (void *)((addr & PAGE_MASK) - off);
}

static void *__bpf_ringbuf_reserve(struct bpf_ringbuf *rb, u64 size)
{
	unsigned long cons_pos, prod_pos, new_prod_pos, flags, pg_off;
	u32 len;
	struct bpf_ringbuf_hdr *hdr;

	if (unlikely(!size || size > RINGBUF_MAX_RECORD_SZ))
		return NULL;

	len = round_up(size + BPF_RINGBUF_HDR_SZ, 8);
	if (len > rb->mask + 1)
		return NULL;

	cons_pos = smp_load_acquire(rb->consumer_pos);

	if (in_nmi()) {
		if (!spin_trylock_irqsave(&rb->spinlock, flags))
			return NULL;
	} else {
		spin_lock_irqsave(&rb->spinlock, flags);
	}

	prod_pos = *rb->producer_pos;
	new_prod_pos = prod_pos + len;

	/* check for out of ringbuf space by ensuring producer position
	 * doesn't advance more than (rb->mask + 1) away
	 */
	if (new_prod_pos - cons_pos > rb->mask) {
		spin_unlock_irqrestore(&rb->spinlock, flags);
		return NULL;
	}

	hdr = rb->data + (prod_pos & rb->mask);
	pg_off = bpf_ringbuf_rec_pg_off(rb, hdr);
	WARN_ON_ONCE(pg_off & ~PAGE_MASK);

	hdr->len = size | BPF_RINGBUF_BUSY_BIT;
	hdr->pg_off = pg_off >> PAGE_SHIFT;

	/* pairs with consumer's smp_load_acquire() */
	smp_store_release(rb->producer_pos, new_prod_pos);

	spin_unlock_irqrestore(&rb->spinlock, flags);

	return (void *)hdr + BPF_RINGBUF_HDR_SZ;
}

BPF_CALL_3(bpf_ringbuf_reserve, struct bpf_map *, map, u64, size, u64, flags)
{
	struct bpf_ringbuf_map *rb_map;

	if (unlikely(flags))
		return 0;

	rb_map = container_of(map, struct bpf_ringbuf_map, map);
	return (unsigned long)__bpf_ringbuf_reserve(rb_map->rb, size);
}

const struct bpf_func_proto bpf_ringbuf_reserve_proto = {
	.func		= bpf_ringbuf_reserve,
	.ret_type	= RET_PTR_TO_ALLOC_MEM_OR_NULL,
	.arg1_type	= ARG_CONST_MAP_PTR,
	.arg2_type	= ARG_CONST_ALLOC_SIZE_OR_ZERO,
	.arg3_type	= ARG_ANYTHING,
};

static void bpf_ringbuf_commit(void *sample, u64 flags, bool discard)
{
	unsigned long rec_pos, cons_pos;
	struct bpf_ringbuf_hdr *hdr;
	struct bpf_ringbuf *rb;
	u32 new_len;

	hdr = sample - BPF_RINGBUF_HDR_SZ;
	rb = bpf_ringbuf_restore_from_rec(hdr);
	new_len = hdr->len ^ BPF_RINGBUF_BUSY_BIT;
	if (discard)
		new_len |= BPF_RINGBUF_DISCARD_BIT;

	/* update record header with correct final size prefix */
	xchg(&hdr->len, new_len);

	/* if consumer caught up and is waiting for our record, notify about
	 * new data availability
	 */
	rec_pos = (void *)hdr - rb->data;
	cons_pos = smp_load_acquire(rb->consumer_pos) & rb->mask;

	if (flags & BPF_RB_FORCE_WAKEUP)
		irq_work_queue(&rb->work);
	else if (cons_pos == rec_pos && !(flags & BPF_RB_NO_WAKEUP))
		irq_work_queue(&rb->work);
}

BPF_CALL_2(bpf_ringbuf_submit, void *, sample, u64, flags)
{
	bpf_ringbuf_commit(sample, flags, false /* discard */);
	return 0;
}

const struct bpf_func_proto bpf_ringbuf_submit_proto = {
	.func		= bpf_ringbuf_submit,
	.ret_type	= RET_VOID,
	.arg1_type	= ARG_PTR_TO_ALLOC_MEM,
	.arg2_type	= ARG_ANYTHING,
};

BPF_CALL_2(bpf_ringbuf_discard, void *, sample, u64, flags)
{
	bpf_ringbuf_commit(sample, flags, true /* discard */);
	return 0;
}

const struct bpf_func_proto bpf_ringbuf_discard_proto = {
	.func		= bpf_ringbuf_discard,
	.ret_type	= RET_VOID,
	.arg1_type	= ARG_PTR_TO_ALLOC_MEM,
	.arg2_type	= ARG_ANYTHING,
};

BPF_CALL_4(bpf_ringbuf_output, struct bpf_map *, map, void *, data, u64, size,
	   u64, flags)
{
	struct bpf_ringbuf_map *rb_map;
	void *rec;

	if (unlikely(!size || (flags & ~(BPF_RB_NO_WAKEUP | BPF_RB_FORCE_WAKEUP))))
		return -EINVAL;

	rb_map = container_of(map, struct bpf_ringbuf_map, map);
	rec = __bpf_ringbuf_reserve(rb_map->rb, size);
	if (!rec)
		return -EAGAIN;

	memcpy(rec, data, size);
	bpf_ringbuf_commit(rec, flags, false /* discard */);
	return 0;
}

const struct bpf_func_proto bpf_ringbuf_output_proto = {
	.func		= bpf_ringbuf_output,
	.ret_type	= RET_INTEGER,
	.arg1_type	= ARG_CONST_MAP_PTR,
	.arg2_type	= ARG_PTR_TO_MEM,
	.arg3_type	= ARG_CONST_STACK_SIZE_OR_ZERO,
	.arg4_type	= ARG_ANYTHING,
};

BPF_CALL_2(bpf_ringbuf_query, struct bpf_map *, map, u64, flags)
{
	struct bpf_ringbuf_map *rb_map;
	struct bpf_ringbuf *rb;
	u64 val;

	rb_map = container_of(map, struct bpf_ringbuf_map, map);
	rb = rb_map->rb;

	switch (flags) {
	case BPF_RB_AVAIL_DATA:
		val = READ_ONCE(*rb->producer_pos) - READ_ONCE(*rb->consumer_pos);
		break;
	case BPF_RB_RING_SIZE:
		val = rb->mask + 1;
		break;
	case BPF_RB_CONS_POS:
		val = READ_ONCE(*rb->consumer_pos);
		break;
	case BPF_RB_PROD_POS:
		val = READ_ONCE(*rb->producer_pos);
		break;
	default:
		return 0;
	}

	return val;
}

const struct bpf_func_proto bpf_ringbuf_query_proto = {
	.func		= bpf_ringbuf_query,
	.ret_type	= RET_INTEGER,
	.arg1_type	= ARG_CONST_MAP_PTR,
	.arg2_type	= ARG_ANYTHING,
};
