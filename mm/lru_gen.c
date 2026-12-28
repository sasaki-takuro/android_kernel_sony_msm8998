// SPDX-License-Identifier: GPL-2.0
/*
 * mm/lru_gen.c - Multi-Gen LRU (zone-based implementation for Linux 4.4)
 *
 * Based on the Multi-Gen LRU design in upstream Linux (Yu Zhao, Google LLC).
 *
 * Phase 2/3A (enabled=0x1 core aging/eviction, enabled=0x3 with PT walk):
 * - Static keys (default OFF) and minimum TTL protection window
 * - Zone-scoped lruvec generation state and per-zone memcg_lru round-robin list
 * - mm_struct / mm_list lifecycle across all zones (including 2-zone systems
 *   such as ZONE_DMA + ZONE_NORMAL)
 * - PID tier controller, generation aging with optional page-table walks
 *   (batched promotion and PMD-batched TLB flush on !CONFIG_ARM64_HW_AFDBM),
 *   eviction via shrink_page_list(), vmscan integration, runtime
 *   0x0 <-> 0x1 <-> 0x3 state switch, and sysfs/debugfs interfaces
 */

#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/mmzone.h>
#include <linux/memcontrol.h>
#include <linux/sched.h>
#include <linux/jiffies.h>
#include <linux/export.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/wait.h>
#include <linux/log2.h>
#include <linux/ctype.h>
#include <linux/init.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/swap.h>
#include <linux/vmstat.h>
#include <linux/blkdev.h>
#include <linux/backing-dev.h>
#include <linux/writeback.h>
#include <linux/vmpressure.h>
#include <linux/hugetlb.h>
#include <linux/mmu_notifier.h>
#include <linux/string.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#ifdef CONFIG_DEBUG_FS
#include <linux/debugfs.h>
#include <linux/fs.h>
#include <linux/seq_file.h>
#include <linux/cgroup.h>
#include <linux/uaccess.h>
#endif

#include "internal.h"

#define lru_to_page(_head)		(list_entry((_head)->prev, struct page, lru))
#define LRU_GEN_PHASE3A_CAPS_MASK	(BIT(LRU_GEN_CORE) | BIT(LRU_GEN_MM_WALK))
#define LRU_GEN_MIGRATE_BATCH		256
#define LRU_GEN_FOLD_BATCH		64
#define LRU_GEN_WALK_BATCH		64
#define LRU_GEN_TLB_BATCH		LRU_GEN_WALK_BATCH
#define LRU_GEN_LOOK_AROUND_BATCH	LRU_GEN_WALK_BATCH
#define LRU_GEN_LOOK_AROUND_SIZE	(LRU_GEN_LOOK_AROUND_BATCH << PAGE_SHIFT)
#define LRU_GEN_MIN_WALK_PAGES		LRU_GEN_WALK_BATCH
#define LRU_GEN_MIN_WALK_INTERVAL	HZ
#define LRU_GEN_MAX_SCAN_BATCH		(SWAP_CLUSTER_MAX * 4)

DEFINE_STATIC_KEY_FALSE(lru_gen_enabled_key);
EXPORT_SYMBOL_GPL(lru_gen_enabled_key);

DEFINE_STATIC_KEY_FALSE(lru_gen_mm_walk_key);
EXPORT_SYMBOL_GPL(lru_gen_mm_walk_key);

/* Minimum thrashing protection window in jiffies (default 0 = disabled). */
unsigned long lru_gen_min_ttl __read_mostly;

/* Serializes runtime 0x0 <-> 0x1 <-> 0x3 transitions and memcg onlining. */
static DEFINE_MUTEX(lru_gen_state_lock);

/*
 * Global fallback mm_list used when !CONFIG_MEMCG or mem_cgroup_disabled().
 */
static struct lru_gen_mm_list global_mm_list = {
	.fifo = LIST_HEAD_INIT(global_mm_list.fifo),
	.lock = __SPIN_LOCK_UNLOCKED(global_mm_list.lock),
	.nr_mms = 0,
};

static inline struct lru_gen_mm_list *
lru_gen_get_mm_list(struct mem_cgroup *memcg)
{
#ifdef CONFIG_MEMCG
	if (memcg)
		return &memcg->mm_list;
#endif
	return &global_mm_list;
}

static inline struct lruvec *lru_gen_get_lruvec(struct mem_cgroup *memcg,
						struct zone *zone)
{
#ifdef CONFIG_MEMCG
	if (memcg)
		return mem_cgroup_zone_lruvec(zone, memcg);
#endif
	return &zone->lruvec;
}

static inline bool lru_gen_global_reclaim(struct scan_control *sc)
{
#ifdef CONFIG_MEMCG
	return !sc->target_mem_cgroup;
#else
	return true;
#endif
}

static inline bool lru_gen_sane_reclaim(struct scan_control *sc)
{
#ifdef CONFIG_MEMCG
	struct mem_cgroup *memcg = sc->target_mem_cgroup;

	if (!memcg)
		return true;
#ifdef CONFIG_CGROUP_WRITEBACK
	if (cgroup_subsys_on_dfl(memory_cgrp_subsys))
		return true;
#endif
	return false;
#else
	return true;
#endif
}

static void lru_gen_fill_lruvec(struct lruvec *lruvec);

void lru_gen_init_zone(struct zone *zone)
{
	BUILD_BUG_ON(LRU_GEN_WIDTH != 3);
	BUILD_BUG_ON(LRU_REFS_WIDTH != MAX_NR_TIERS - 2);
	BUILD_BUG_ON(LRU_GEN_MASK == 0 || LRU_REFS_MASK == 0);
	BUILD_BUG_ON((LRU_GEN_MASK & LRU_REFS_MASK) != 0);

#ifdef CONFIG_MEMCG
	{
		int gen;

		zone->lruvec.zone = zone;
		spin_lock_init(&zone->memcg_lru.lock);
		zone->memcg_lru.gen = 0;
		zone->memcg_lru.nr_memcgs = 0;
		for (gen = 0; gen < MAX_NR_GENS; gen++)
			INIT_LIST_HEAD(&zone->memcg_lru.fifo[gen]);
	}
#endif
}

void lru_gen_init_lruvec(struct lruvec *lruvec)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	struct lru_gen_mm_state *mm_state = &lruvec->mm_state;
	int gen, type, tier, i;

	lrugen->max_seq = MIN_NR_GENS;
	lrugen->min_seq[0] = 1;
	lrugen->min_seq[1] = 1;
	lrugen->enabled = false;

	for (gen = 0; gen < MAX_NR_GENS; gen++) {
		lrugen->timestamps[gen] = jiffies;
		for (type = 0; type < ANON_AND_FILE; type++) {
			INIT_LIST_HEAD(&lrugen->lists[gen][type]);
			lrugen->nr_pages[gen][type] = 0;
		}
	}

	for (type = 0; type < ANON_AND_FILE; type++) {
		for (tier = 0; tier < MAX_NR_TIERS; tier++) {
			lrugen->avg_refaulted[type][tier] = 0;
			lrugen->avg_total[type][tier] = 0;
			for (gen = 0; gen < NR_HIST_GENS; gen++) {
				atomic_long_set(&lrugen->evicted[gen][type][tier], 0);
				atomic_long_set(&lrugen->refaulted[gen][type][tier], 0);
				if (tier)
					lrugen->protected[gen][type][tier - 1] = 0;
			}
		}
	}

#ifdef CONFIG_MEMCG
	INIT_LIST_HEAD(&lrugen->list);
	lrugen->gen = 0;
	lrugen->on_memcg_lru = false;
#endif

	mm_state->seq = MIN_NR_GENS - 1;
	mm_state->head = &global_mm_list.fifo;
	mm_state->tail = &global_mm_list.fifo;
	init_waitqueue_head(&mm_state->wait);
	mm_state->nr_walkers = 0;
	mm_state->last_walk = jiffies - LRU_GEN_MIN_WALK_INTERVAL;
	for (i = 0; i < NR_MM_STATS; i++)
		atomic_long_set(&mm_state->stats[i], 0);
}

void lru_gen_init_mm(struct mm_struct *mm)
{
	INIT_LIST_HEAD(&mm->lru_gen.list);
	spin_lock_init(&mm->lru_gen.lock);
#ifdef CONFIG_MEMCG
	mm->lru_gen.memcg = NULL;
#endif
}

static void lru_gen_add_mm_locked(struct mm_struct *mm,
				  struct mem_cgroup *memcg)
{
	struct lru_gen_mm_list *mm_list = lru_gen_get_mm_list(memcg);

	spin_lock(&mm_list->lock);
	list_add_tail(&mm->lru_gen.list, &mm_list->fifo);
	mm_list->nr_mms++;
	spin_unlock(&mm_list->lock);
}

static void lru_gen_del_mm_locked(struct mm_struct *mm,
				  struct mem_cgroup *memcg)
{
	struct lru_gen_mm_list *mm_list = lru_gen_get_mm_list(memcg);
	struct zone *zone;

	spin_lock(&mm_list->lock);

	/*
	 * Advance any per-zone walker cursors across all zones (e.g. both
	 * ZONE_DMA and ZONE_NORMAL on Node 0) before unlinking this mm.
	 */
	for_each_zone(zone) {
		struct lruvec *lruvec = lru_gen_get_lruvec(memcg, zone);
		struct lru_gen_mm_state *mm_state = &lruvec->mm_state;

		if (mm_state->head == &mm->lru_gen.list &&
		    mm_state->tail == &mm->lru_gen.list) {
			/* Last remaining mm in the current walk snapshot. */
			mm_state->head = &mm_list->fifo;
			mm_state->tail = &mm_list->fifo;
		} else {
			if (mm_state->head == &mm->lru_gen.list)
				mm_state->head = mm_state->head->next;
			if (mm_state->tail == &mm->lru_gen.list)
				mm_state->tail = mm_state->tail->prev;
		}
	}

	list_del_init(&mm->lru_gen.list);
	VM_WARN_ON_ONCE(!mm_list->nr_mms);
	mm_list->nr_mms--;

	spin_unlock(&mm_list->lock);
}

#ifdef CONFIG_MEMCG
static struct mem_cgroup *lru_gen_get_mm_memcg(struct mm_struct *mm)
{
	struct mem_cgroup *memcg;
	struct mem_cgroup *root;

	if (mem_cgroup_disabled())
		return NULL;

	root = mem_cgroup_from_css(mem_cgroup_root_css);
	if (unlikely(!root))
		return NULL;

	rcu_read_lock();
	do {
		memcg = mem_cgroup_from_task(rcu_dereference(mm->owner));
		if (unlikely(!memcg))
			memcg = root;
	} while (!css_tryget(&memcg->css));
	rcu_read_unlock();

	return memcg;
}
#endif

void lru_gen_add_mm(struct mm_struct *mm)
{
	struct mem_cgroup *memcg = NULL;

	if (WARN_ON_ONCE(mm == &init_mm))
		return;

	spin_lock(&mm->lru_gen.lock);
	if (WARN_ON_ONCE(!list_empty(&mm->lru_gen.list))) {
		spin_unlock(&mm->lru_gen.lock);
		return;
	}
#ifdef CONFIG_MEMCG
	memcg = lru_gen_get_mm_memcg(mm);
	mm->lru_gen.memcg = memcg;
#endif
	lru_gen_add_mm_locked(mm, memcg);
	spin_unlock(&mm->lru_gen.lock);
}

void lru_gen_del_mm(struct mm_struct *mm)
{
	struct mem_cgroup *memcg = NULL;

	spin_lock(&mm->lru_gen.lock);
	if (list_empty(&mm->lru_gen.list)) {
		spin_unlock(&mm->lru_gen.lock);
		return;
	}
#ifdef CONFIG_MEMCG
	memcg = mm->lru_gen.memcg;
	mm->lru_gen.memcg = NULL;
#endif
	lru_gen_del_mm_locked(mm, memcg);
	spin_unlock(&mm->lru_gen.lock);

#ifdef CONFIG_MEMCG
	if (memcg)
		css_put(&memcg->css);
#endif
}

#ifdef CONFIG_MEMCG
void lru_gen_migrate_mm(struct mm_struct *mm)
{
	struct mem_cgroup *old_memcg, *new_memcg;
	struct mem_cgroup *root;

	if (mem_cgroup_disabled())
		return;

	root = mem_cgroup_from_css(mem_cgroup_root_css);
	if (unlikely(!root))
		return;

	spin_lock(&mm->lru_gen.lock);
	if (list_empty(&mm->lru_gen.list)) {
		spin_unlock(&mm->lru_gen.lock);
		return;
	}

	old_memcg = mm->lru_gen.memcg;

	rcu_read_lock();
	do {
		new_memcg = mem_cgroup_from_task(rcu_dereference(mm->owner));
		if (unlikely(!new_memcg))
			new_memcg = root;
		if (new_memcg == old_memcg) {
			rcu_read_unlock();
			spin_unlock(&mm->lru_gen.lock);
			return;
		}
	} while (!css_tryget(&new_memcg->css));
	rcu_read_unlock();

	lru_gen_del_mm_locked(mm, old_memcg);
	lru_gen_add_mm_locked(mm, new_memcg);
	mm->lru_gen.memcg = new_memcg;

	spin_unlock(&mm->lru_gen.lock);

	if (old_memcg)
		css_put(&old_memcg->css);
}

void lru_gen_init_memcg(struct mem_cgroup *memcg)
{
	INIT_LIST_HEAD(&memcg->mm_list.fifo);
	spin_lock_init(&memcg->mm_list.lock);
	memcg->mm_list.nr_mms = 0;
}

void lru_gen_init_memcg_lruvec(struct lruvec *lruvec,
			       struct mem_cgroup *memcg)
{
	lruvec->mm_state.head = &memcg->mm_list.fifo;
	lruvec->mm_state.tail = &memcg->mm_list.fifo;
}

void lru_gen_online_memcg(struct mem_cgroup *memcg)
{
	struct zone *zone;

	if (mem_cgroup_disabled())
		return;

	mutex_lock(&lru_gen_state_lock);
	for_each_zone(zone) {
		struct lruvec *lruvec = mem_cgroup_zone_lruvec(zone, memcg);
		struct lru_gen_struct *lrugen = &lruvec->lrugen;

		if (lru_gen_enabled()) {
			lru_gen_fill_lruvec(lruvec);
		} else {
			lruvec_lock_irq(lruvec);
			lrugen->enabled = false;
			lruvec_unlock_irq(lruvec);
		}

		spin_lock(&zone->memcg_lru.lock);
		if (!lrugen->on_memcg_lru) {
			int gen = zone->memcg_lru.gen;

			lrugen->gen = gen;
			list_add_tail(&lrugen->list,
				      &zone->memcg_lru.fifo[gen]);
			lrugen->on_memcg_lru = true;
			zone->memcg_lru.nr_memcgs++;
		}
		spin_unlock(&zone->memcg_lru.lock);
	}
	mutex_unlock(&lru_gen_state_lock);
}

void lru_gen_offline_memcg(struct mem_cgroup *memcg)
{
	/*
	 * Keep offline memcg lruvecs linked in zone->memcg_lru until
	 * css_released so any remaining pages can still be reclaimed.
	 */
}

static void lru_gen_unlink_memcg_zone(struct mem_cgroup *memcg,
				      struct zone *zone)
{
	struct lruvec *lruvec = mem_cgroup_zone_lruvec(zone, memcg);
	struct lru_gen_struct *lrugen = &lruvec->lrugen;

	VM_WARN_ON_ONCE(READ_ONCE(lruvec->mm_state.nr_walkers));

	spin_lock(&zone->memcg_lru.lock);
	if (lrugen->on_memcg_lru) {
		list_del_init(&lrugen->list);
		lrugen->on_memcg_lru = false;
		VM_WARN_ON_ONCE(!zone->memcg_lru.nr_memcgs);
		zone->memcg_lru.nr_memcgs--;
	}
	spin_unlock(&zone->memcg_lru.lock);
}

void lru_gen_release_memcg(struct mem_cgroup *memcg)
{
	struct zone *zone;

	if (mem_cgroup_disabled())
		return;

	for_each_zone(zone) {
		int nid = zone_to_nid(zone);

		if (!memcg->nodeinfo[nid])
			continue;
		lru_gen_unlink_memcg_zone(memcg, zone);
	}
}

void lru_gen_exit_memcg(struct mem_cgroup *memcg)
{
	lru_gen_release_memcg(memcg);
	VM_WARN_ON_ONCE(!list_empty(&memcg->mm_list.fifo));
	VM_WARN_ON_ONCE(memcg->mm_list.nr_mms);
}
#endif /* CONFIG_MEMCG */

/******************************************************************************
 *                     PID tier controller & aging
 ******************************************************************************/

struct ctrl_pos {
	unsigned long refaulted;
	unsigned long total;
	int gain;
};

static void reset_ctrl_pos(struct lruvec *lruvec, int type, bool clear)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	int hist = lru_hist_from_seq(lrugen->min_seq[type]);
	int tier;

	for (tier = 0; tier < MAX_NR_TIERS; tier++) {
		unsigned long refaulted, evicted, protected, total;

		refaulted = atomic_long_xchg(&lrugen->refaulted[hist][type][tier], 0);
		evicted = atomic_long_xchg(&lrugen->evicted[hist][type][tier], 0);
		if (tier) {
			protected = lrugen->protected[hist][type][tier - 1];
			lrugen->protected[hist][type][tier - 1] = 0;
		} else {
			protected = 0;
		}

		if (clear) {
			lrugen->avg_refaulted[type][tier] = 0;
			lrugen->avg_total[type][tier] = 0;
			continue;
		}

		total = evicted + protected;
		lrugen->avg_refaulted[type][tier] =
			(lrugen->avg_refaulted[type][tier] + refaulted) / 2;
		lrugen->avg_total[type][tier] =
			(lrugen->avg_total[type][tier] + total) / 2;
	}
}

static void read_ctrl_pos(struct lruvec *lruvec, int type, int tier, int gain,
			  struct ctrl_pos *pos)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	int hist = lru_hist_from_seq(lrugen->min_seq[type]);

	pos->refaulted = lrugen->avg_refaulted[type][tier] +
			 atomic_long_read(&lrugen->refaulted[hist][type][tier]);
	pos->total = lrugen->avg_total[type][tier] +
		     atomic_long_read(&lrugen->evicted[hist][type][tier]);
	if (tier)
		pos->total += lrugen->protected[hist][type][tier - 1];
	pos->gain = gain;
}

static bool positive_ctrl_err(struct ctrl_pos *sp, struct ctrl_pos *pv)
{
	/*
	 * Protect higher tier (pv) when its refault rate exceeds the tier-0
	 * setpoint (sp) with +1 smoothing so tier protection stays bounded as
	 * protected pages accumulate in pv->total.
	 */
	u64 lhs = (u64)pv->refaulted * (sp->total + 1) * pv->gain;
	u64 rhs = (u64)(sp->refaulted + 1) * (pv->total + 1) * sp->gain;

	return lhs > rhs;
}

static unsigned long lru_gen_type_pages(struct lru_gen_struct *lrugen, int type)
{
	unsigned long total = 0;
	unsigned long seq;

	for (seq = lrugen->min_seq[type];
	     seq <= lrugen->max_seq && seq - lrugen->min_seq[type] < MAX_NR_GENS;
	     seq++) {
		long nr = READ_ONCE(lrugen->nr_pages[lru_gen_from_seq(seq)][type]);

		if (nr > 0)
			total += nr;
	}

	return total;
}

/*
 * Advance min_seq[type] past empty oldest generations without dropping
 * lruvec_lock_irq.
 */
static void try_to_inc_min_seq_empty_locked(struct lruvec *lruvec)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	int type;

	for (type = 0; type < ANON_AND_FILE; type++) {
		while (lrugen->min_seq[type] + MIN_NR_GENS <= lrugen->max_seq) {
			int gen = lru_gen_from_seq(lrugen->min_seq[type]);

			if (!list_empty(&lrugen->lists[gen][type]))
				break;

			VM_BUG_ON(lrugen->nr_pages[gen][type] != 0);
			reset_ctrl_pos(lruvec, type, false);
			WRITE_ONCE(lrugen->min_seq[type],
				   lrugen->min_seq[type] + 1);
		}
	}
}

/*
 * Advance min_seq[type] past empty oldest generations.
 * When !can_swap and anon's oldest generation would block max_seq from
 * advancing for file cache, fold anon pages into min_seq[0] + 1 in bounded
 * batches (may temporarily drop and re-acquire lruvec_lock_irq).
 *
 * Returns false if lrugen was disabled while the lock was dropped.
 */
static bool try_to_inc_min_seq_locked(struct lruvec *lruvec, bool can_swap)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;

	try_to_inc_min_seq_empty_locked(lruvec);

	if (!can_swap &&
	    lrugen->max_seq - lrugen->min_seq[0] >= MAX_NR_GENS - 1) {
		unsigned long seq = lrugen->min_seq[0];
		int old_gen = lru_gen_from_seq(seq);
		int new_gen = lru_gen_from_seq(seq + 1);
		struct list_head *src = &lrugen->lists[old_gen][0];
		struct list_head *dst = &lrugen->lists[new_gen][0];
		int batch = 0;

		while (!list_empty(src)) {
			struct page *page = list_first_entry(src, struct page,
							     lru);

			VM_BUG_ON_PAGE(!PageLRU(page), page);
			VM_BUG_ON_PAGE(page_lru_gen(page) != old_gen, page);

			lru_gen_set_gen(page, new_gen);
			lru_gen_update_size(lruvec, page, old_gen, new_gen);
			list_move_tail(&page->lru, dst);

			if (++batch >= LRU_GEN_FOLD_BATCH && !list_empty(src)) {
				batch = 0;
				lruvec_unlock_irq(lruvec);
				cond_resched();
				lruvec_lock_irq(lruvec);

				if (!lrugen->enabled)
					return false;
				if (lrugen->min_seq[0] != seq)
					return true;
			}
		}

		VM_BUG_ON(lrugen->nr_pages[old_gen][0] != 0);
		reset_ctrl_pos(lruvec, 0, false);
		WRITE_ONCE(lrugen->min_seq[0], seq + 1);
	}

	return true;
}

static bool should_run_aging(struct lruvec *lruvec, unsigned long max_seq,
			     bool can_swap, bool *need_aging)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	unsigned long min_seq_file = READ_ONCE(lrugen->min_seq[1]);
	unsigned long min_seq_anon = READ_ONCE(lrugen->min_seq[0]);
	unsigned long min_seq_eff;
	unsigned long total, young, old;
	int max_gen = lru_gen_from_seq(max_seq);

	*need_aging = false;

	total = lru_gen_type_pages(lrugen, 1);
	if (can_swap)
		total += lru_gen_type_pages(lrugen, 0);
	if (!total)
		return false;

	min_seq_eff = can_swap ? min(min_seq_anon, min_seq_file) : min_seq_file;

	/* Fewer than MIN_NR_GENS + 1 gens: oldest gen is still active. */
	if (max_seq - min_seq_eff < MIN_NR_GENS) {
		*need_aging = true;
		return true;
	}

	/* Already at MAX_NR_GENS generations: must evict before aging. */
	if (max_seq - min_seq_eff >= MAX_NR_GENS - 1)
		return false;

	/* Proactively age when pages are heavily concentrated in max_seq. */
	young = max_t(long, 0, READ_ONCE(lrugen->nr_pages[max_gen][1]));
	old = max_t(long, 0,
		    READ_ONCE(lrugen->nr_pages[lru_gen_from_seq(min_seq_file)][1]));
	if (can_swap) {
		young += max_t(long, 0, READ_ONCE(lrugen->nr_pages[max_gen][0]));
		old += max_t(long, 0,
			     READ_ONCE(lrugen->nr_pages[lru_gen_from_seq(min_seq_anon)][0]));
	}

	if (young * MIN_NR_GENS > total || old * MAX_NR_GENS < total)
		return true;

	return false;
}

/******************************************************************************
 *                          Page table walker
 ******************************************************************************/

struct lru_gen_mm_walk {
	struct lruvec *lruvec;
	struct zone *zone;
	struct vm_area_struct *vma;
	unsigned long start_pfn;
	unsigned long end_pfn;
	unsigned long max_seq;
	int max_gen;
	bool can_swap;
	unsigned int nr_batch;
	unsigned int nr_tlb;
	struct page *batch[LRU_GEN_WALK_BATCH];
	unsigned long tlb_addrs[LRU_GEN_TLB_BATCH];
	unsigned long mm_stats[NR_MM_STATS];
};

static inline bool lru_gen_need_tlb_flush(void)
{
#if defined(CONFIG_ARM64) && !defined(CONFIG_ARM64_HW_AFDBM)
	return true;
#else
	return false;
#endif
}

static void lru_gen_flush_tlb(struct vm_area_struct *vma,
			      struct lru_gen_mm_walk *walk)
{
	unsigned int i, n = walk->nr_tlb;

	if (!n)
		return;

	walk->nr_tlb = 0;

	if (n == 1) {
		flush_tlb_page(vma, walk->tlb_addrs[0]);
		return;
	}

#ifdef CONFIG_ARM64
	{
		unsigned long asid = ASID(vma->vm_mm) << 48;

		dsb(ishst);
		for (i = 0; i < n; i++) {
			unsigned long addr = asid | (walk->tlb_addrs[i] >> 12);

			__tlbi(vale1is, addr);
			__tlbi_user(vale1is, addr);
		}
		dsb(ish);
	}
#else
	for (i = 0; i < n; i++)
		flush_tlb_page(vma, walk->tlb_addrs[i]);
#endif
}

static void lru_gen_reset_mm_state(struct lruvec *lruvec, unsigned long seq)
{
	struct lru_gen_mm_list *mm_list =
		lru_gen_get_mm_list(lruvec_memcg(lruvec));
	struct lru_gen_mm_state *mm_state = &lruvec->mm_state;
	int i;

	spin_lock(&mm_list->lock);
	mm_state->seq = seq;
	mm_state->head = &mm_list->fifo;
	mm_state->tail = &mm_list->fifo;
	mm_state->last_walk = jiffies - LRU_GEN_MIN_WALK_INTERVAL;
	for (i = 0; i < NR_MM_STATS; i++)
		atomic_long_set(&mm_state->stats[i], 0);
	spin_unlock(&mm_list->lock);
}

static int lru_gen_nr_mm_walkers(struct lruvec *lruvec)
{
	struct lru_gen_mm_list *mm_list =
		lru_gen_get_mm_list(lruvec_memcg(lruvec));
	int nr;

	spin_lock(&mm_list->lock);
	nr = lruvec->mm_state.nr_walkers;
	spin_unlock(&mm_list->lock);

	return nr;
}

static void lru_gen_drain_mm_walkers(struct lruvec *lruvec)
{
	wait_event(lruvec->mm_state.wait, !lru_gen_nr_mm_walkers(lruvec));
}

static void lru_gen_promote_batch(struct lru_gen_mm_walk *walk)
{
	struct lruvec *lruvec = walk->lruvec;
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	struct zone *zone = walk->zone;
	unsigned int i, n = walk->nr_batch;

	if (!n)
		return;

	walk->nr_batch = 0;

	lruvec_lock_irq(lruvec);
	if (likely(lrugen->enabled)) {
		int new_gen = lru_gen_from_seq(lrugen->max_seq);

		for (i = 0; i < n; i++) {
			struct page *page = walk->batch[i];
			int old_gen, type;

			if (!PageLRU(page) || PageUnevictable(page))
				continue;
			if (unlikely(page_zone(page) != zone))
				continue;
			if (unlikely(mem_cgroup_page_lruvec(page, zone) !=
				     lruvec))
				continue;

			old_gen = page_lru_gen(page);
			if (old_gen < 0 || old_gen == new_gen)
				continue;

			type = page_is_file_cache(page);
			VM_BUG_ON_PAGE(PageActive(page), page);

			lru_gen_promote_gen(page, new_gen);
			lru_gen_update_size(lruvec, page, old_gen, new_gen);
			list_move(&page->lru, &lrugen->lists[new_gen][type]);
		}
	}
	lruvec_unlock_irq(lruvec);

	/* Drop page references strictly outside zone->lru_lock. */
	for (i = 0; i < n; i++)
		put_page(walk->batch[i]);
}

static bool lru_gen_scan_pte(struct lru_gen_mm_walk *walk,
			     unsigned long addr, pte_t *pte,
			     bool clear_max_gen)
{
	pte_t ptent = *pte;
	unsigned long pfn;
	struct page *page;
	int gen;

	if (pte_none(ptent) || !pte_present(ptent) || pte_special(ptent))
		return false;
#ifdef CONFIG_ARM64
	if (!pte_valid(ptent) || unlikely(pte_cont(ptent)))
		return false;
#endif
	pfn = pte_pfn(ptent);
	if (pfn < walk->start_pfn || pfn >= walk->end_pfn)
		return false;

	if (clear_max_gen)
		walk->mm_stats[MM_LEAF_TOTAL]++;

	if (!pte_young(ptent)) {
		if (clear_max_gen)
			walk->mm_stats[MM_LEAF_OLD]++;
		return false;
	}

	if (unlikely(!pfn_valid(pfn)))
		return false;

	page = compound_head(pfn_to_page(pfn));
	if (unlikely(page_zone(page) != walk->zone))
		return false;
	if (!walk->can_swap && !page_is_file_cache(page))
		return false;
	if (!PageLRU(page) || PageUnevictable(page))
		return false;
	if (mem_cgroup_page_lruvec(page, walk->zone) != walk->lruvec)
		return false;

	gen = page_lru_gen(page);
	if (gen < 0)
		return false;
	if (!clear_max_gen && gen == walk->max_gen)
		return false;

	if (!ptep_clear_young_notify(walk->vma, addr, pte))
		return false;

	if (clear_max_gen)
		walk->mm_stats[MM_LEAF_YOUNG]++;
	else
		walk->mm_stats[MM_LOOK_AROUND_YOUNG]++;

	if (lru_gen_need_tlb_flush() && walk->nr_tlb < LRU_GEN_TLB_BATCH)
		walk->tlb_addrs[walk->nr_tlb++] = addr;

	if (gen != walk->max_gen &&
	    walk->nr_batch < LRU_GEN_WALK_BATCH &&
	    get_page_unless_zero(page))
		walk->batch[walk->nr_batch++] = page;

	return true;
}

static void walk_pte_range(pmd_t *pmd, unsigned long start, unsigned long end,
			   struct lru_gen_mm_walk *walk)
{
	struct vm_area_struct *vma = walk->vma;
	struct mm_struct *mm = vma->vm_mm;
	unsigned long addr = start;
	spinlock_t *ptl;
	pte_t *pte;

	pte = pte_offset_map_lock(mm, pmd, addr, &ptl);

	for (;;) {
		if (lru_gen_scan_pte(walk, addr, pte, true) &&
		    (walk->nr_batch == LRU_GEN_WALK_BATCH ||
		     walk->nr_tlb == LRU_GEN_TLB_BATCH)) {
			pte_unmap_unlock(pte, ptl);

			lru_gen_flush_tlb(vma, walk);
			lru_gen_promote_batch(walk);

			if (addr >= end - PAGE_SIZE)
				return;

			cond_resched();
			addr += PAGE_SIZE;
			pte = pte_offset_map_lock(mm, pmd, addr, &ptl);
			continue;
		}

		if (addr >= end - PAGE_SIZE)
			break;
		addr += PAGE_SIZE;
		pte++;
	}

	pte_unmap_unlock(pte, ptl);

	lru_gen_flush_tlb(vma, walk);
	lru_gen_promote_batch(walk);
}

/*
 * Look around up to LRU_GEN_LOOK_AROUND_BATCH (64) adjacent PTEs within the
 * same PMD and VMA when eviction hits a young mapped page under rmap lock
 * (anon_vma/i_mmap read lock + ptl, without mmap_sem).
 *
 * Always releases @ptl via pte_unmap_unlock(@pte, @ptl) before returning.
 * Returns true if the target @pte was young and cleared.
 */
bool lru_gen_look_around(struct page *page, struct vm_area_struct *vma,
			 unsigned long address, pte_t *pte, spinlock_t *ptl)
{
	struct zone *zone = page_zone(page);
	struct lruvec *lruvec = mem_cgroup_page_lruvec(page, zone);
	struct lru_gen_mm_walk walk;
	unsigned long aligned, start, end;

	BUILD_BUG_ON(LRU_GEN_LOOK_AROUND_SIZE > PMD_SIZE ||
		     (PMD_SIZE & (LRU_GEN_LOOK_AROUND_SIZE - 1)));
	BUILD_BUG_ON(LRU_GEN_LOOK_AROUND_BATCH > LRU_GEN_TLB_BATCH);

#ifdef CONFIG_ARM64
	if (!pte_valid(*pte) || unlikely(pte_cont(*pte))) {
		pte_unmap_unlock(pte, ptl);
		return false;
	}
#endif

	if (!ptep_clear_young_notify(vma, address, pte)) {
		pte_unmap_unlock(pte, ptl);
		return false;
	}

	if (!READ_ONCE(lruvec->lrugen.enabled)) {
		pte_unmap_unlock(pte, ptl);
		flush_tlb_page(vma, address);
		return true;
	}

	aligned = address & ~(LRU_GEN_LOOK_AROUND_SIZE - 1);
	start = max(aligned, vma->vm_start);
	end = min(aligned + LRU_GEN_LOOK_AROUND_SIZE, vma->vm_end);

	memset(&walk, 0, sizeof(walk));
	walk.lruvec = lruvec;
	walk.zone = zone;
	walk.vma = vma;
	walk.start_pfn = zone->zone_start_pfn;
	walk.end_pfn = zone_end_pfn(zone);
	walk.max_seq = READ_ONCE(lruvec->lrugen.max_seq);
	walk.max_gen = lru_gen_from_seq(walk.max_seq);
	walk.can_swap = get_nr_swap_pages() > 0;
	walk.tlb_addrs[walk.nr_tlb++] = address;
	walk.mm_stats[MM_LOOK_AROUND] = 1;

	if (likely(address >= start && address < end)) {
		unsigned long addr = start;
		pte_t *cur_pte = pte - ((address - start) >> PAGE_SHIFT);

		for (;;) {
			if (addr != address)
				lru_gen_scan_pte(&walk, addr, cur_pte, false);

			if (addr >= end - PAGE_SIZE)
				break;
			addr += PAGE_SIZE;
			cur_pte++;
		}
	}

	pte_unmap_unlock(pte, ptl);

	lru_gen_flush_tlb(vma, &walk);
	lru_gen_promote_batch(&walk);

	atomic_long_add(walk.mm_stats[MM_LOOK_AROUND],
			&lruvec->mm_state.stats[MM_LOOK_AROUND]);
	if (walk.mm_stats[MM_LOOK_AROUND_YOUNG])
		atomic_long_add(walk.mm_stats[MM_LOOK_AROUND_YOUNG],
				&lruvec->mm_state.stats[MM_LOOK_AROUND_YOUNG]);

	return true;
}

static void walk_pmd_range(pud_t *pud, unsigned long start, unsigned long end,
			   struct lru_gen_mm_walk *walk)
{
	unsigned long addr = start;
	unsigned long next;
	pmd_t *pmd;

	pmd = pmd_offset(pud, addr);
	do {
		pmd_t pmdval;

		next = pmd_addr_end(addr, end);
		pmdval = READ_ONCE(*pmd);
		if (pmd_none(pmdval) || !pmd_present(pmdval) ||
		    pmd_trans_huge(pmdval) || unlikely(pmd_bad(pmdval)))
			continue;

		walk_pte_range(pmd, addr, next, walk);
		cond_resched();
	} while (pmd++, addr = next, addr != end);
}

static void walk_pud_range(pgd_t *pgd, unsigned long start, unsigned long end,
			   struct lru_gen_mm_walk *walk)
{
	unsigned long addr = start;
	unsigned long next;
	pud_t *pud;

	pud = pud_offset(pgd, addr);
	do {
		next = pud_addr_end(addr, end);
		if (pud_none_or_clear_bad(pud))
			continue;

		walk_pmd_range(pud, addr, next, walk);
	} while (pud++, addr = next, addr != end);
}

static void walk_pgd_range(unsigned long start, unsigned long end,
			   struct lru_gen_mm_walk *walk)
{
	struct mm_struct *mm = walk->vma->vm_mm;
	unsigned long addr = start;
	unsigned long next;
	pgd_t *pgd;

	pgd = pgd_offset(mm, addr);
	do {
		next = pgd_addr_end(addr, end);
		if (pgd_none_or_clear_bad(pgd))
			continue;

		walk_pud_range(pgd, addr, next, walk);
	} while (pgd++, addr = next, addr != end);
}

static bool should_skip_vma(struct vm_area_struct *vma, bool can_swap)
{
	if (vma->vm_flags & (VM_LOCKED | VM_SPECIAL | VM_SEQ_READ))
		return true;

	if (is_vm_hugetlb_page(vma))
		return true;

	if (!(vma->vm_flags & (VM_READ | VM_WRITE | VM_EXEC)))
		return true;

	if (!can_swap && vma_is_anonymous(vma))
		return true;

	return false;
}

static void walk_mm(struct mm_struct *mm, struct lru_gen_mm_walk *walk)
{
	struct vm_area_struct *vma;

	if (!get_mm_rss(mm))
		return;
	if (!walk->can_swap && !get_mm_counter(mm, MM_FILEPAGES))
		return;

	if (!down_read_trylock(&mm->mmap_sem))
		return;

	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		if (!READ_ONCE(walk->lruvec->lrugen.enabled) ||
		    READ_ONCE(walk->lruvec->lrugen.max_seq) != walk->max_seq ||
		    !lru_gen_mm_walk_enabled() ||
		    fatal_signal_pending(current))
			break;

		if (should_skip_vma(vma, walk->can_swap))
			continue;

		walk->vma = vma;
		walk_pgd_range(vma->vm_start, vma->vm_end, walk);
	}

	walk->vma = NULL;
	up_read(&mm->mmap_sem);
}

static struct mm_struct *get_next_mm(struct lruvec *lruvec,
				     unsigned long max_seq,
				     bool *walking,
				     bool *last)
{
	struct lru_gen_mm_list *mm_list =
		lru_gen_get_mm_list(lruvec_memcg(lruvec));
	struct lru_gen_mm_state *mm_state = &lruvec->mm_state;
	struct mm_struct *mm = NULL;
	bool started = false;

	*last = false;

	spin_lock(&mm_list->lock);

	if (!READ_ONCE(lruvec->lrugen.enabled) ||
	    READ_ONCE(lruvec->lrugen.max_seq) != max_seq ||
	    !lru_gen_mm_walk_enabled()) {
		if (*walking) {
			*walking = false;
			if (!--mm_state->nr_walkers)
				wake_up_all(&mm_state->wait);
		}
		goto unlock;
	}

	if (mm_state->seq != max_seq) {
		if (mm_state->nr_walkers)
			goto unlock;

		mm_state->seq = max_seq;
		if (list_empty(&mm_list->fifo)) {
			mm_state->head = &mm_list->fifo;
			mm_state->tail = &mm_list->fifo;
		} else {
			mm_state->head = mm_list->fifo.next;
			mm_state->tail = mm_list->fifo.prev;
		}
		started = true;
	}

	while (mm_state->head != &mm_list->fifo) {
		struct list_head *pos = mm_state->head;
		struct mm_struct *cand = list_entry(pos, struct mm_struct,
						    lru_gen.list);

		if (pos == mm_state->tail) {
			mm_state->head = &mm_list->fifo;
			mm_state->tail = &mm_list->fifo;
		} else {
			mm_state->head = pos->next;
		}

		if (mmget_not_zero(cand)) {
			mm = cand;
			break;
		}
	}

	if (mm) {
		if (!*walking) {
			mm_state->nr_walkers++;
			*walking = true;
		}
	} else {
		if (*walking) {
			*walking = false;
			if (!--mm_state->nr_walkers) {
				*last = true;
				wake_up_all(&mm_state->wait);
			}
		} else if (started) {
			*last = true;
		}
	}

unlock:
	spin_unlock(&mm_list->lock);
	return mm;
}

static void put_mm_walker(struct lruvec *lruvec, bool *walking)
{
	struct lru_gen_mm_list *mm_list;
	struct lru_gen_mm_state *mm_state;

	if (!*walking)
		return;

	mm_list = lru_gen_get_mm_list(lruvec_memcg(lruvec));
	mm_state = &lruvec->mm_state;

	spin_lock(&mm_list->lock);
	*walking = false;
	if (!--mm_state->nr_walkers)
		wake_up_all(&mm_state->wait);
	spin_unlock(&mm_list->lock);
}

static bool walk_mm_list(struct lruvec *lruvec, unsigned long max_seq,
			 bool can_swap)
{
	struct zone *zone = lruvec_zone(lruvec);
	struct lru_gen_mm_walk walk;
	struct mm_struct *mm;
	bool walking = false;
	bool last = false;

	memset(&walk, 0, sizeof(walk));
	walk.lruvec = lruvec;
	walk.zone = zone;
	walk.start_pfn = zone->zone_start_pfn;
	walk.end_pfn = zone_end_pfn(zone);
	walk.max_seq = max_seq;
	walk.max_gen = lru_gen_from_seq(max_seq);
	walk.can_swap = can_swap;

	for (;;) {
		mm = get_next_mm(lruvec, max_seq, &walking, &last);
		if (!mm)
			break;

		walk_mm(mm, &walk);
		mmput_async(mm);

		if (fatal_signal_pending(current)) {
			put_mm_walker(lruvec, &walking);
			last = false;
			break;
		}
	}

	if (walk.mm_stats[MM_LEAF_TOTAL]) {
		struct lru_gen_mm_state *mm_state = &lruvec->mm_state;
		int i;

		for (i = 0; i < NR_MM_STATS; i++) {
			if (walk.mm_stats[i])
				atomic_long_add(walk.mm_stats[i],
						&mm_state->stats[i]);
		}
	}

	if (last)
		WRITE_ONCE(lruvec->mm_state.last_walk, jiffies);

	return last;
}

static bool should_walk_mm(struct lruvec *lruvec, bool can_swap)
{
	struct lru_gen_mm_state *mm_state = &lruvec->mm_state;
	struct zone *zone = lruvec_zone(lruvec);
	unsigned long mapped;

	/* Join an already-running walk rather than advancing max_seq under it. */
	if (READ_ONCE(mm_state->nr_walkers))
		return true;

	mapped = zone_page_state(zone, NR_FILE_MAPPED);
	if (can_swap)
		mapped += zone_page_state(zone, NR_ANON_PAGES);
	if (mapped < LRU_GEN_MIN_WALK_PAGES)
		return false;

	if (time_is_after_jiffies(READ_ONCE(mm_state->last_walk) +
				  LRU_GEN_MIN_WALK_INTERVAL))
		return false;

	return true;
}

/*
 * Advance max_seq by 1, optionally walking mapped page tables for this zone
 * first when LRU_GEN_MM_WALK is enabled.
 */
static bool try_to_inc_max_seq(struct lruvec *lruvec, unsigned long max_seq,
			       bool can_swap, bool walk_mm, bool force_walk)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	struct zone *zone = lruvec_zone(lruvec);
	int prev, next, type, tier;
	bool success = false;

	if (walk_mm && lru_gen_mm_walk_enabled() &&
	    (force_walk || should_walk_mm(lruvec, can_swap))) {
		bool can_age = false;

		lruvec_lock_irq(lruvec);
		if (lrugen->enabled && lrugen->max_seq == max_seq &&
		    try_to_inc_min_seq_locked(lruvec, can_swap) &&
		    lrugen->enabled && lrugen->max_seq == max_seq &&
		    lrugen->max_seq - min(lrugen->min_seq[0],
					  lrugen->min_seq[1]) <
		    MAX_NR_GENS - 1)
			can_age = true;
		lruvec_unlock_irq(lruvec);

		if (!can_age)
			return false;

		if (!walk_mm_list(lruvec, max_seq, can_swap))
			return false;
	}

	lruvec_lock_irq(lruvec);

	if (!lrugen->enabled || lrugen->max_seq != max_seq)
		goto unlock;

	if (!try_to_inc_min_seq_locked(lruvec, can_swap))
		goto unlock;

	if (!lrugen->enabled || lrugen->max_seq != max_seq)
		goto unlock;

	/* Both anon and file must have room for (max_seq + 1). */
	if (lrugen->max_seq - min(lrugen->min_seq[0], lrugen->min_seq[1]) >=
	    MAX_NR_GENS - 1)
		goto unlock;

	next = lru_gen_from_seq(lrugen->max_seq + 1);
	VM_BUG_ON(!list_empty(&lrugen->lists[next][0]) ||
		  lrugen->nr_pages[next][0] != 0);
	VM_BUG_ON(!list_empty(&lrugen->lists[next][1]) ||
		  lrugen->nr_pages[next][1] != 0);

	/*
	 * Generation (max_seq - 1) transitions from active to inactive as
	 * max_seq increments. Keep zone and memcg LRU counters consistent
	 * with lru_gen_is_active().
	 */
	prev = lru_gen_from_seq(lrugen->max_seq - 1);
	for (type = 0; type < ANON_AND_FILE; type++) {
		long delta = lrugen->nr_pages[prev][type];
		enum lru_list lru = type * LRU_FILE;

		if (!delta)
			continue;

		VM_WARN_ON_ONCE(delta < 0);
		mem_cgroup_update_lru_size(lruvec, lru + LRU_ACTIVE, -delta);
		mem_cgroup_update_lru_size(lruvec, lru, delta);
		__mod_zone_page_state(zone, NR_LRU_BASE + lru + LRU_ACTIVE,
				      -delta);
		__mod_zone_page_state(zone, NR_LRU_BASE + lru, delta);
	}

	/* Reset history counters for the recycled generation slot. */
	for (type = 0; type < ANON_AND_FILE; type++) {
		for (tier = 0; tier < MAX_NR_TIERS; tier++) {
			atomic_long_set(&lrugen->evicted[next][type][tier], 0);
			atomic_long_set(&lrugen->refaulted[next][type][tier], 0);
			if (tier)
				lrugen->protected[next][type][tier - 1] = 0;
		}
	}

	lrugen->timestamps[next] = jiffies;
	WRITE_ONCE(lrugen->max_seq, lrugen->max_seq + 1);
	success = true;

unlock:
	lruvec_unlock_irq(lruvec);
	return success;
}

static void age_lruvec(struct lruvec *lruvec, bool can_swap)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	int i;

	/*
	 * Loop at most MIN_NR_GENS times so a freshly populated lruvec with
	 * all pages in max_seq can advance into an inactive generation in a
	 * single reclaim pass. Run at most one PT walk (i == 0) per pass and
	 * never run a proactive second aging when min_seq is already inactive.
	 */
	for (i = 0; i < MIN_NR_GENS; i++) {
		unsigned long max_seq;
		bool need_aging = false;
		bool active_lruvec = false;

		lruvec_lock_irq(lruvec);
		if (lrugen->enabled &&
		    try_to_inc_min_seq_locked(lruvec, can_swap) &&
		    lrugen->enabled) {
			max_seq = lrugen->max_seq;
			active_lruvec = true;
		}
		lruvec_unlock_irq(lruvec);

		if (!active_lruvec)
			break;

		if (!should_run_aging(lruvec, max_seq, can_swap, &need_aging))
			break;

		if (i > 0 && !need_aging)
			break;

		if (!try_to_inc_max_seq(lruvec, max_seq, can_swap,
					i == 0, false))
			break;

		if (!need_aging)
			break;
	}
}

/******************************************************************************
 *                          Eviction engine
 ******************************************************************************/

/*
 * Choose anon (0) or file (1) to scan next, or -1 if nothing is evictable.
 * Caller holds lruvec_lock_irq(lruvec).
 */
static int get_type_to_scan(struct lruvec *lruvec, int swappiness,
			    struct scan_control *sc, bool can_swap)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	struct zone *zone = lruvec_zone(lruvec);
	unsigned long anon_seq = lrugen->min_seq[0];
	unsigned long file_seq = lrugen->min_seq[1];
	long anon_nr, file_nr;
	bool anon_ok, file_ok;

	file_nr = lrugen->nr_pages[lru_gen_from_seq(file_seq)][1];
	anon_nr = can_swap ? lrugen->nr_pages[lru_gen_from_seq(anon_seq)][0] : 0;

	file_ok = file_nr > 0;
	anon_ok = can_swap && anon_nr > 0;

	if (!file_ok && !anon_ok)
		return -1;
	if (!anon_ok)
		return 1;
	if (!file_ok)
		return 0;

	/* Prevent the file cache trap on global reclaim. */
	if (lru_gen_global_reclaim(sc)) {
		unsigned long zonefree = zone_page_state(zone, NR_FREE_PAGES);
		unsigned long zonefile = zone_page_state(zone, NR_ACTIVE_FILE) +
					 zone_page_state(zone, NR_INACTIVE_FILE);

		if (unlikely(zonefile + zonefree <= high_wmark_pages(zone)))
			return 0;
	}

	if (swappiness >= 200)
		return 0;

	/* Keep oldest anon and file generations advancing together. */
	if (anon_seq < file_seq)
		return 0;
	if (file_seq < anon_seq)
		return 1;

	/*
	 * Both types are at the same oldest generation.
	 * Compare swappiness-weighted tier-0 refault rates for anon vs file;
	 * fall back to size-weighted balance under
	 * CONFIG_BALANCE_ANON_FILE_RECLAIM (or priority 0) when refault errors
	 * tie (e.g. both zero).
	 */
	{
		int anon_gain = max(swappiness, 1);
		int file_gain = max(200 - swappiness, 1);
		struct ctrl_pos anon_pos, file_pos;
		u64 file_err, anon_err;

		read_ctrl_pos(lruvec, 0, 0, file_gain, &anon_pos);
		read_ctrl_pos(lruvec, 1, 0, anon_gain, &file_pos);

		file_err = (u64)file_pos.refaulted *
			   max(anon_pos.total, 1UL) * file_pos.gain;
		anon_err = (u64)anon_pos.refaulted *
			   max(file_pos.total, 1UL) * anon_pos.gain;

		if (file_err > anon_err)
			return 0;
		if (anon_err > file_err)
			return 1;

		if (IS_ENABLED(CONFIG_BALANCE_ANON_FILE_RECLAIM) ||
		    !sc->priority) {
			if ((u64)anon_nr * anon_gain > (u64)file_nr * file_gain)
				return 0;
			return 1;
		}
	}

	return 1;
}

unsigned long lru_gen_min_ttl_backoff(void)
{
	unsigned long min_ttl = READ_ONCE(lru_gen_min_ttl);

	if (!min_ttl)
		return 0;

	return clamp_t(unsigned long, min_ttl, 1UL, max(1, HZ / 20));
}

static bool lru_gen_min_ttl_bypass(struct scan_control *sc)
{
	return !READ_ONCE(lru_gen_min_ttl) ||
	       sc->hibernation_mode ||
	       sc->ignore_min_ttl;
}

static bool lru_gen_type_min_ttl_protected_locked(struct lru_gen_struct *lrugen,
						  int type,
						  unsigned long min_ttl)
{
	unsigned long seq;

	for (seq = lrugen->min_seq[type];
	     seq <= lrugen->max_seq && seq - lrugen->min_seq[type] < MAX_NR_GENS;
	     seq++) {
		int gen = lru_gen_from_seq(seq);

		if (list_empty(&lrugen->lists[gen][type]))
			continue;

		return time_is_after_jiffies(lrugen->timestamps[gen] + min_ttl);
	}

	return false;
}

static bool lru_gen_min_ttl_protected(struct lru_gen_struct *lrugen,
				      int type, struct scan_control *sc)
{
	unsigned long min_ttl = READ_ONCE(lru_gen_min_ttl);
	unsigned long birth;

	if (!min_ttl || sc->hibernation_mode || sc->ignore_min_ttl)
		return false;

	birth = READ_ONCE(lrugen->timestamps[lru_gen_from_seq(lrugen->min_seq[type])]);
	return time_is_after_jiffies(birth + min_ttl);
}

/*
 * Check whether every eligible type (file, and anon when @can_swap) in @lruvec
 * is currently protected by lru_gen_min_ttl. Used before age_lruvec() so
 * protected lruvecs do not wastefully age or walk page tables.
 */
static bool lru_gen_lruvec_min_ttl_protected(struct lruvec *lruvec,
					     bool can_swap,
					     struct scan_control *sc)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	unsigned long min_ttl = READ_ONCE(lru_gen_min_ttl);
	bool has_eligible = false;
	bool protected = true;

	if (lru_gen_min_ttl_bypass(sc))
		return false;

	lruvec_lock_irq(lruvec);
	if (!lrugen->enabled) {
		lruvec_unlock_irq(lruvec);
		return false;
	}

	try_to_inc_min_seq_empty_locked(lruvec);

	if (lru_gen_type_pages(lrugen, 1) > 0) {
		has_eligible = true;
		if (!lru_gen_type_min_ttl_protected_locked(lrugen, 1, min_ttl))
			protected = false;
	}

	if (protected && can_swap && lru_gen_type_pages(lrugen, 0) > 0) {
		has_eligible = true;
		if (!lru_gen_type_min_ttl_protected_locked(lrugen, 0, min_ttl))
			protected = false;
	}
	lruvec_unlock_irq(lruvec);

	return has_eligible && protected;
}

/*
 * Classify a page at the tail of the oldest generation under lruvec_lock_irq.
 * Returns true if the page was promoted/sorted out of the oldest generation
 * and should not be isolated for eviction.
 */
static bool sort_page(struct lruvec *lruvec, struct page *page,
		      struct scan_control *sc, int type, int gen,
		      unsigned long seq, struct ctrl_pos *sp)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	bool can_promote = lrugen->max_seq > seq;
	int refs, tier, new_gen, hist;

	/* Move pages incompatible with constrained reclaim out of min_seq. */
	if ((!sc->may_writepage && (PageDirty(page) || PageWriteback(page))) ||
	    (!sc->may_unmap && page_mapped(page))) {
		if (!can_promote)
			return false;

		new_gen = lru_gen_from_seq(seq + 1);
		lru_gen_set_gen(page, new_gen);
		lru_gen_update_size(lruvec, page, gen, new_gen);
		list_move(&page->lru, &lrugen->lists[new_gen][type]);
		return true;
	}

	/* Protect higher access tiers when their refault rate beats tier 0. */
	refs = lru_gen_page_refs(page);
	tier = lru_tier_from_refs(refs);
	if (tier > 0 && can_promote && sc->priority > 0) {
		struct ctrl_pos pv;

		read_ctrl_pos(lruvec, type, tier, 1, &pv);
		if (positive_ctrl_err(sp, &pv)) {
			hist = lru_hist_from_seq(seq);
			new_gen = lru_gen_from_seq(seq + 1);

			lru_gen_clear_refs(page);
			lru_gen_set_gen(page, new_gen);
			lru_gen_update_size(lruvec, page, gen, new_gen);
			list_move(&page->lru, &lrugen->lists[new_gen][type]);
			lrugen->protected[hist][type][tier - 1] +=
				hpage_nr_pages(page);
			return true;
		}
	}

	return false;
}

static unsigned long isolate_pages(struct lruvec *lruvec,
				   unsigned long max_nr,
				   struct list_head *dst,
				   unsigned long *nr_scanned,
				   struct scan_control *sc,
				   int type)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	unsigned long seq = lrugen->min_seq[type];
	int gen = lru_gen_from_seq(seq);
	struct list_head *src = &lrugen->lists[gen][type];
	isolate_mode_t mode = 0;
	struct ctrl_pos sp;
	unsigned long taken = 0;
	unsigned long scanned = 0;
	unsigned long max_scan = max(max_nr * 4, (unsigned long)LRU_GEN_MAX_SCAN_BATCH);

	if (!sc->may_unmap)
		mode |= ISOLATE_UNMAPPED;
	if (!sc->may_writepage)
		mode |= ISOLATE_CLEAN;

	read_ctrl_pos(lruvec, type, 0, 1, &sp);

	while (taken < max_nr && scanned < max_scan && !list_empty(src)) {
		struct page *page = lru_to_page(src);
		int nr_pages;

		VM_BUG_ON_PAGE(!PageLRU(page), page);
		VM_BUG_ON_PAGE(PageUnevictable(page), page);
		VM_BUG_ON_PAGE(PageActive(page), page);
		VM_BUG_ON_PAGE(page_lru_gen(page) != gen, page);

		scanned++;

		if (sort_page(lruvec, page, sc, type, gen, seq, &sp))
			continue;

		switch (__isolate_lru_page(page, mode)) {
		case 0:
			nr_pages = hpage_nr_pages(page);
			lru_gen_clear_gen(page);
			lru_gen_update_size(lruvec, page, gen, -1);
			list_move(&page->lru, dst);
			taken += nr_pages;
			break;

		case -EBUSY:
			list_move(&page->lru, src);
			continue;

		default:
			BUG();
		}
	}

	if (list_empty(src))
		try_to_inc_min_seq_empty_locked(lruvec);

	*nr_scanned = scanned;
	return taken;
}

static unsigned long evict_pages(struct lruvec *lruvec,
				 struct scan_control *sc,
				 int type,
				 unsigned long *ret_scanned)
{
	LIST_HEAD(page_list);
	struct zone *zone = lruvec_zone(lruvec);
	struct zone_reclaim_stat *reclaim_stat = &lruvec->reclaim_stat;
	unsigned long nr_scanned = 0;
	unsigned long nr_taken = 0;
	unsigned long nr_reclaimed = 0;
	unsigned long nr_dirty = 0;
	unsigned long nr_unqueued_dirty = 0;
	unsigned long nr_congested = 0;
	unsigned long nr_writeback = 0;
	unsigned long nr_immediate = 0;
	int safe = 0;

	*ret_scanned = 0;

	while (unlikely(vmscan_too_many_isolated(zone, type, sc, safe))) {
		congestion_wait(BLK_RW_ASYNC, HZ / 10);

		if (fatal_signal_pending(current))
			return SWAP_CLUSTER_MAX;

		safe = 1;
	}

	lru_add_drain();

	lruvec_lock_irq(lruvec);
	if (!lruvec->lrugen.enabled) {
		lruvec_unlock_irq(lruvec);
		return 0;
	}

	if (lru_gen_min_ttl_protected(&lruvec->lrugen, type, sc)) {
		lruvec_unlock_irq(lruvec);
		return 0;
	}

	nr_taken = isolate_pages(lruvec, SWAP_CLUSTER_MAX, &page_list,
				 &nr_scanned, sc, type);

	if (nr_taken)
		__mod_zone_page_state(zone, NR_ISOLATED_ANON + type, nr_taken);

	if (lru_gen_global_reclaim(sc) && nr_scanned) {
		__mod_zone_page_state(zone, NR_PAGES_SCANNED, nr_scanned);
		if (current_is_kswapd())
			__count_zone_vm_events(PGSCAN_KSWAPD, zone, nr_scanned);
		else
			__count_zone_vm_events(PGSCAN_DIRECT, zone, nr_scanned);
	}
	lruvec_unlock_irq(lruvec);

	*ret_scanned = nr_scanned;
	if (!nr_taken)
		return 0;

	nr_reclaimed = vmscan_shrink_page_list(&page_list, zone, sc,
					       &nr_dirty, &nr_unqueued_dirty,
					       &nr_congested, &nr_writeback,
					       &nr_immediate);

	lruvec_lock_irq(lruvec);
	reclaim_stat->recent_scanned[type] += nr_taken;

	if (lru_gen_global_reclaim(sc)) {
		if (current_is_kswapd())
			__count_zone_vm_events(PGSTEAL_KSWAPD, zone,
					       nr_reclaimed);
		else
			__count_zone_vm_events(PGSTEAL_DIRECT, zone,
					       nr_reclaimed);
	}

	vmscan_putback_inactive_pages(lruvec, &page_list);
	__mod_zone_page_state(zone, NR_ISOLATED_ANON + type, -nr_taken);
	lruvec_unlock_irq(lruvec);

	mem_cgroup_uncharge_list(&page_list);
	free_hot_cold_page_list(&page_list, true);

	if (nr_writeback && nr_writeback == nr_taken)
		set_bit(ZONE_WRITEBACK, &zone->flags);

	if (lru_gen_sane_reclaim(sc)) {
		if (nr_dirty && nr_dirty == nr_congested)
			set_bit(ZONE_CONGESTED, &zone->flags);

		if (nr_unqueued_dirty == nr_taken)
			set_bit(ZONE_DIRTY, &zone->flags);

		if (nr_immediate && vmscan_current_may_throttle())
			congestion_wait(BLK_RW_ASYNC, HZ / 10);
	}

	if (!sc->hibernation_mode && !current_is_kswapd() &&
	    vmscan_current_may_throttle())
		wait_iff_congested(zone, BLK_RW_ASYNC, HZ / 10);

	return nr_reclaimed;
}

static void __lru_gen_shrink_lruvec(struct lruvec *lruvec, int swappiness,
				    struct scan_control *sc,
				    unsigned long *lru_pages,
				    bool *min_ttl_protected,
				    bool *had_unprotected)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	struct zone *zone = lruvec_zone(lruvec);
	struct blk_plug plug;
	unsigned long anon_pages, file_pages, total_pages;
	unsigned long nr_to_scan, scanned = 0;
	bool can_swap;
	bool did_scan = false;
	int stall_count = 0;

	if (!READ_ONCE(lrugen->enabled)) {
		*lru_pages = 0;
		return;
	}

	anon_pages = lru_gen_type_pages(lrugen, 0);
	file_pages = lru_gen_type_pages(lrugen, 1);
	total_pages = anon_pages + file_pages;
	*lru_pages = total_pages;

	if (!total_pages || sc->nr_reclaimed >= sc->nr_to_reclaim)
		return;

	if (!sc->may_swap || get_nr_swap_pages() <= 0) {
		swappiness = 0;
		can_swap = false;
	} else if (!swappiness && lru_gen_global_reclaim(sc)) {
		unsigned long zonefree = zone_page_state(zone, NR_FREE_PAGES);
		unsigned long zonefile = zone_page_state(zone, NR_ACTIVE_FILE) +
					 zone_page_state(zone, NR_INACTIVE_FILE);

		if (unlikely(zonefile + zonefree <= high_wmark_pages(zone))) {
			swappiness = 1;
			can_swap = true;
		} else {
			can_swap = false;
		}
	} else {
		can_swap = swappiness > 0;
	}

	if (!file_pages && (!can_swap || !anon_pages))
		return;

	if (lru_gen_lruvec_min_ttl_protected(lruvec, can_swap, sc)) {
		if (min_ttl_protected)
			*min_ttl_protected = true;
		return;
	}

	age_lruvec(lruvec, can_swap);

	nr_to_scan = max(total_pages >> sc->priority,
			 (unsigned long)SWAP_CLUSTER_MAX);

	blk_start_plug(&plug);
	while (scanned < nr_to_scan && sc->nr_reclaimed < sc->nr_to_reclaim) {
		unsigned long batch_scanned = 0;
		unsigned long reclaimed;
		int type;

		lruvec_lock_irq(lruvec);
		if (!lrugen->enabled) {
			lruvec_unlock_irq(lruvec);
			break;
		}
		try_to_inc_min_seq_empty_locked(lruvec);
		type = get_type_to_scan(lruvec, swappiness, sc, can_swap);
		if (type >= 0 && lru_gen_min_ttl_protected(lrugen, type, sc)) {
			int other = 1 - type;

			if ((other == 1 || can_swap) &&
			    lrugen->nr_pages[lru_gen_from_seq(lrugen->min_seq[other])][other] > 0 &&
			    !lru_gen_min_ttl_protected(lrugen, other, sc)) {
				type = other;
			} else {
				if (min_ttl_protected)
					*min_ttl_protected = true;
				type = -1;
			}
		}
		lruvec_unlock_irq(lruvec);

		if (type < 0)
			break;

		reclaimed = evict_pages(lruvec, sc, type, &batch_scanned);
		sc->nr_reclaimed += reclaimed;
		scanned += max(batch_scanned, reclaimed);
		if (reclaimed || batch_scanned)
			did_scan = true;

		if (!reclaimed && !batch_scanned) {
			if (++stall_count >= MAX_NR_GENS)
				break;
		} else {
			stall_count = 0;
		}

		if (fatal_signal_pending(current))
			break;
	}
	blk_finish_plug(&plug);

	if (did_scan && had_unprotected)
		*had_unprotected = true;

	throttle_vm_writeout(sc->gfp_mask);
}

void lru_gen_shrink_lruvec(struct lruvec *lruvec, int swappiness,
			   struct scan_control *sc,
			   unsigned long *lru_pages)
{
	__lru_gen_shrink_lruvec(lruvec, swappiness, sc, lru_pages, NULL, NULL);
}

#ifdef CONFIG_MEMCG
/*
 * Pop the next memcg lruvec from zone->memcg_lru in strict round-robin order
 * across the generation buckets and rotate it to the next bucket.
 * Returns a referenced memcg (caller must css_put), or NULL if none left.
 */
static struct mem_cgroup *lru_gen_next_memcg(struct zone *zone,
					     unsigned long *remaining)
{
	struct lru_gen_memcg *memcg_lru = &zone->memcg_lru;
	struct mem_cgroup *memcg = NULL;

	spin_lock(&memcg_lru->lock);
	while (*remaining > 0) {
		struct lru_gen_struct *lrugen;
		struct lruvec *lruvec;
		struct mem_cgroup *cand;
		int cur_gen, next_gen, tries;

		for (tries = 0; tries < MAX_NR_GENS; tries++) {
			if (!list_empty(&memcg_lru->fifo[memcg_lru->gen]))
				break;
			memcg_lru->gen = (memcg_lru->gen + 1) % MAX_NR_GENS;
		}

		cur_gen = memcg_lru->gen;
		if (list_empty(&memcg_lru->fifo[cur_gen])) {
			*remaining = 0;
			break;
		}

		(*remaining)--;
		lrugen = list_first_entry(&memcg_lru->fifo[cur_gen],
					  struct lru_gen_struct, list);
		next_gen = (cur_gen + 1) % MAX_NR_GENS;
		lrugen->gen = next_gen;
		list_move_tail(&lrugen->list, &memcg_lru->fifo[next_gen]);

		lruvec = container_of(lrugen, struct lruvec, lrugen);
		cand = lruvec_memcg(lruvec);
		if (cand && css_tryget(&cand->css)) {
			memcg = cand;
			break;
		}
	}
	spin_unlock(&memcg_lru->lock);

	return memcg;
}
#endif

static void shrink_zone_mglru_pass(struct zone *zone, struct scan_control *sc,
				   bool is_classzone,
				   unsigned long *zone_lru_pages,
				   bool *any_protected,
				   bool *any_unprotected)
{
#ifdef CONFIG_MEMCG
	if (!mem_cgroup_disabled()) {
		if (lru_gen_global_reclaim(sc)) {
			unsigned long remaining;
			struct mem_cgroup *memcg;

			remaining = max(1UL, READ_ONCE(zone->memcg_lru.nr_memcgs));
			while ((memcg = lru_gen_next_memcg(zone, &remaining)) != NULL) {
				unsigned long lru_pages = 0;
				unsigned long scanned;
				struct lruvec *lruvec;
				int swappiness;

				if (mem_cgroup_low(NULL, memcg)) {
					if (!sc->may_thrash) {
						css_put(&memcg->css);
						continue;
					}
					mem_cgroup_events(memcg, MEMCG_LOW, 1);
				}

				lruvec = mem_cgroup_zone_lruvec(zone, memcg);
				swappiness = mem_cgroup_swappiness(memcg);
				scanned = sc->nr_scanned;

				__lru_gen_shrink_lruvec(lruvec, swappiness, sc,
							&lru_pages,
							any_protected,
							any_unprotected);
				*zone_lru_pages += lru_pages;

				if (is_classzone)
					vmscan_shrink_slab(sc->gfp_mask,
							   zone_to_nid(zone),
							   memcg,
							   sc->nr_scanned - scanned,
							   lru_pages);

				css_put(&memcg->css);

				if (sc->nr_reclaimed >= sc->nr_to_reclaim)
					break;
			}
			return;
		}

		/* Targeted memcg limit reclaim walks the subtree under root. */
		{
			struct mem_cgroup *root = sc->target_mem_cgroup;
			struct mem_cgroup_reclaim_cookie reclaim = {
				.zone = zone,
				.priority = sc->priority,
			};
			struct mem_cgroup *memcg;

			memcg = mem_cgroup_iter(root, NULL, &reclaim);
			do {
				unsigned long lru_pages = 0;
				unsigned long scanned;
				struct lruvec *lruvec;
				int swappiness;

				if (mem_cgroup_low(root, memcg)) {
					if (!sc->may_thrash)
						continue;
					mem_cgroup_events(memcg, MEMCG_LOW, 1);
				}

				lruvec = mem_cgroup_zone_lruvec(zone, memcg);
				swappiness = mem_cgroup_swappiness(memcg);
				scanned = sc->nr_scanned;

				__lru_gen_shrink_lruvec(lruvec, swappiness, sc,
							&lru_pages,
							any_protected,
							any_unprotected);
				*zone_lru_pages += lru_pages;

				if (memcg && is_classzone)
					vmscan_shrink_slab(sc->gfp_mask,
							   zone_to_nid(zone),
							   memcg,
							   sc->nr_scanned - scanned,
							   lru_pages);

				if (sc->nr_reclaimed >= sc->nr_to_reclaim) {
					mem_cgroup_iter_break(root, memcg);
					break;
				}
			} while ((memcg = mem_cgroup_iter(root, memcg, &reclaim)));
			return;
		}
	}
#endif

	__lru_gen_shrink_lruvec(&zone->lruvec, vm_swappiness, sc,
				zone_lru_pages, any_protected, any_unprotected);
}

bool lru_gen_shrink_zone(struct zone *zone, struct scan_control *sc,
			 bool is_classzone)
{
	struct reclaim_state *reclaim_state = current->reclaim_state;
	unsigned long nr_reclaimed, nr_scanned;
	bool any_protected = false;
	bool any_unprotected = false;
	bool reclaimable = false;

	do {
		unsigned long zone_lru_pages = 0;

		nr_reclaimed = sc->nr_reclaimed;
		nr_scanned = sc->nr_scanned;

		shrink_zone_mglru_pass(zone, sc, is_classzone, &zone_lru_pages,
				       &any_protected, &any_unprotected);

		if (lru_gen_global_reclaim(sc) && is_classzone)
			vmscan_shrink_slab(sc->gfp_mask, zone_to_nid(zone),
					   NULL, sc->nr_scanned - nr_scanned,
					   zone_lru_pages);

		vmpressure(sc->gfp_mask, sc->target_mem_cgroup,
			   sc->nr_scanned - nr_scanned,
			   sc->nr_reclaimed - nr_reclaimed);

		if (reclaim_state) {
			sc->nr_reclaimed += reclaim_state->reclaimed_slab;
			reclaim_state->reclaimed_slab = 0;
		}

		if (sc->nr_reclaimed - nr_reclaimed)
			reclaimable = true;

	} while (vmscan_should_continue_reclaim(zone,
						sc->nr_reclaimed - nr_reclaimed,
						sc->nr_scanned - nr_scanned,
						sc));

	if (any_protected && !any_unprotected && !reclaimable) {
		sc->zone_min_ttl_protected = 1;
		sc->min_ttl_protected = 1;
	}

	return reclaimable;
}

/******************************************************************************
 *                   Runtime state switch (0x0 <-> 0x1)
 ******************************************************************************/

static void lru_gen_fill_lruvec(struct lruvec *lruvec)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	struct zone *zone = lruvec_zone(lruvec);
	unsigned long max_seq;
	enum lru_list lru;
	int type, gen;

	lruvec_lock_irq(lruvec);
	if (lrugen->enabled) {
		lruvec_unlock_irq(lruvec);
		return;
	}

	/*
	 * All MGLRU generation lists must be empty while disabled.
	 * Ensure min_seq is inactive (max_seq - min_seq == MIN_NR_GENS)
	 * without ever moving generation numbers backward.
	 */
	for (type = 0; type < ANON_AND_FILE; type++) {
		for (gen = 0; gen < MAX_NR_GENS; gen++) {
			VM_BUG_ON(!list_empty(&lrugen->lists[gen][type]));
			VM_BUG_ON(lrugen->nr_pages[gen][type] != 0);
		}
		if (lrugen->max_seq - lrugen->min_seq[type] > MIN_NR_GENS)
			WRITE_ONCE(lrugen->min_seq[type],
				   lrugen->max_seq - MIN_NR_GENS);
	}
	while (lrugen->max_seq - min(lrugen->min_seq[0], lrugen->min_seq[1]) <
	       MIN_NR_GENS) {
		int next = lru_gen_from_seq(lrugen->max_seq + 1);

		lrugen->timestamps[next] = jiffies;
		WRITE_ONCE(lrugen->max_seq, lrugen->max_seq + 1);
	}
	max_seq = lrugen->max_seq;

	/*
	 * Enable MGLRU before draining legacy lists so concurrent additions go
	 * straight to lrugen->lists and legacy lists shrink monotonically even
	 * across lock drops.
	 */
	lrugen->enabled = true;

	for_each_evictable_lru(lru) {
		struct list_head *src = &lruvec->lists[lru];
		bool active = is_active_lru(lru);
		int batch = 0;

		while (!list_empty(src)) {
			struct page *page = list_first_entry(src, struct page,
							     lru);
			int nr_pages = hpage_nr_pages(page);
			int p_type = page_is_file_cache(page);
			unsigned long seq;

			VM_BUG_ON_PAGE(!PageLRU(page), page);
			VM_BUG_ON_PAGE(PageUnevictable(page), page);
			VM_BUG_ON_PAGE(page_lru_gen(page) >= 0, page);

			list_del(&page->lru);
			mem_cgroup_update_lru_size(lruvec, lru, -nr_pages);
			__mod_zone_page_state(zone, NR_LRU_BASE + lru,
					      -nr_pages);

			if (active)
				seq = lrugen->max_seq;
			else if ((p_type == 0 && !PageSwapCache(page)) ||
				 (PageReclaim(page) &&
				  (PageDirty(page) || PageWriteback(page))))
				seq = lrugen->min_seq[p_type] + 1;
			else
				seq = lrugen->min_seq[p_type];

			/* Append to tail while walking head->tail to preserve order. */
			lru_gen_add_page_seq(lruvec, page, seq, true);

			if (++batch >= LRU_GEN_MIGRATE_BATCH &&
			    !list_empty(src)) {
				batch = 0;
				lruvec_unlock_irq(lruvec);
				cond_resched();
				lruvec_lock_irq(lruvec);
			}
		}
	}

	lruvec_unlock_irq(lruvec);

	lru_gen_reset_mm_state(lruvec, max_seq - 1);
}

static void lru_gen_clear_page_mglru_flags(struct page *page, bool active)
{
	unsigned long old_flags, new_flags;

	old_flags = READ_ONCE(page->flags);
	for (;;) {
		unsigned long prev;

		new_flags = old_flags & ~(LRU_GEN_MASK | LRU_REFS_MASK |
					  BIT(PG_workingset) | BIT(PG_active));
		if (active)
			new_flags |= BIT(PG_active);

		prev = cmpxchg(&page->flags, old_flags, new_flags);
		if (prev == old_flags)
			break;
		old_flags = prev;
	}
}

static void lru_gen_clear_lruvec(struct lruvec *lruvec)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	unsigned long max_seq, min_seq;
	int i, type;

	lruvec_lock_irq(lruvec);
	if (!lrugen->enabled) {
		lruvec_unlock_irq(lruvec);
		return;
	}

	/*
	 * Mark disabled first so no new pages enter lrugen->lists and max_seq
	 * stays frozen while draining in interruptible batches.
	 */
	lrugen->enabled = false;
	max_seq = lrugen->max_seq;
	min_seq = min(lrugen->min_seq[0], lrugen->min_seq[1]);

	for (i = 0; i < MAX_NR_GENS && i <= max_seq - min_seq; i++) {
		unsigned long seq = max_seq - i;
		int gen = lru_gen_from_seq(seq);
		bool active = lru_gen_is_active(lruvec, gen);

		for (type = 0; type < ANON_AND_FILE; type++) {
			enum lru_list lru = type * LRU_FILE +
					    (active ? LRU_ACTIVE : 0);
			struct list_head *src = &lrugen->lists[gen][type];
			struct list_head *dst = &lruvec->lists[lru];
			int batch = 0;

			while (!list_empty(src)) {
				struct page *page = list_first_entry(src,
							struct page, lru);
				int nr_pages = hpage_nr_pages(page);

				VM_BUG_ON_PAGE(!PageLRU(page), page);
				VM_BUG_ON_PAGE(PageUnevictable(page), page);
				VM_BUG_ON_PAGE(page_lru_gen(page) != gen, page);

				lru_gen_clear_page_mglru_flags(page, active);

				/*
				 * Zone and memcg LRU counters for @lru already
				 * match active/inactive via lru_gen_is_active().
				 */
				lrugen->nr_pages[gen][type] -= nr_pages;
				VM_BUG_ON_PAGE(lrugen->nr_pages[gen][type] < 0,
					       page);
				list_move_tail(&page->lru, dst);

				if (++batch >= LRU_GEN_MIGRATE_BATCH &&
				    !list_empty(src)) {
					batch = 0;
					lruvec_unlock_irq(lruvec);
					cond_resched();
					lruvec_lock_irq(lruvec);
				}
			}
			VM_BUG_ON(lrugen->nr_pages[gen][type] != 0);
		}
	}

	for (i = 0; i < MAX_NR_GENS; i++) {
		for (type = 0; type < ANON_AND_FILE; type++) {
			VM_BUG_ON(!list_empty(&lrugen->lists[i][type]));
			VM_BUG_ON(lrugen->nr_pages[i][type] != 0);
		}
	}

	lruvec_unlock_irq(lruvec);
}

static void lru_gen_migrate_all_lruvecs(bool enable)
{
	struct zone *zone;

#ifdef CONFIG_MEMCG
	if (!mem_cgroup_disabled()) {
		struct mem_cgroup *memcg = NULL;

		while ((memcg = mem_cgroup_iter(NULL, memcg, NULL)) != NULL) {
			for_each_zone(zone) {
				struct lruvec *lruvec;

				if (!memcg->nodeinfo[zone_to_nid(zone)])
					continue;
				lruvec = mem_cgroup_zone_lruvec(zone, memcg);
				if (enable)
					lru_gen_fill_lruvec(lruvec);
				else
					lru_gen_clear_lruvec(lruvec);
			}
		}
		return;
	}
#endif

	for_each_zone(zone) {
		if (enable)
			lru_gen_fill_lruvec(&zone->lruvec);
		else
			lru_gen_clear_lruvec(&zone->lruvec);
	}
}

static void lru_gen_reset_all_mm_states(void)
{
	struct zone *zone;

#ifdef CONFIG_MEMCG
	if (!mem_cgroup_disabled()) {
		struct mem_cgroup *memcg = NULL;

		while ((memcg = mem_cgroup_iter(NULL, memcg, NULL)) != NULL) {
			for_each_zone(zone) {
				struct lruvec *lruvec;

				if (!memcg->nodeinfo[zone_to_nid(zone)])
					continue;
				lruvec = mem_cgroup_zone_lruvec(zone, memcg);
				lru_gen_reset_mm_state(lruvec,
					READ_ONCE(lruvec->lrugen.max_seq) - 1);
			}
		}
		return;
	}
#endif

	for_each_zone(zone)
		lru_gen_reset_mm_state(&zone->lruvec,
				       READ_ONCE(zone->lruvec.lrugen.max_seq) - 1);
}

static void lru_gen_drain_all_mm_walkers(void)
{
	struct zone *zone;

#ifdef CONFIG_MEMCG
	if (!mem_cgroup_disabled()) {
		struct mem_cgroup *memcg = NULL;

		while ((memcg = mem_cgroup_iter(NULL, memcg, NULL)) != NULL) {
			for_each_zone(zone) {
				struct lruvec *lruvec;

				if (!memcg->nodeinfo[zone_to_nid(zone)])
					continue;
				lruvec = mem_cgroup_zone_lruvec(zone, memcg);
				lru_gen_drain_mm_walkers(lruvec);
			}
		}
		return;
	}
#endif

	for_each_zone(zone)
		lru_gen_drain_mm_walkers(&zone->lruvec);
}

static void lru_gen_change_state(unsigned int caps)
{
	bool enable_core = !!(caps & BIT(LRU_GEN_CORE));
	bool enable_walk = !!(caps & BIT(LRU_GEN_MM_WALK));
	bool cur_core, cur_walk;

	mutex_lock(&lru_gen_state_lock);

	cur_core = lru_gen_enabled();
	cur_walk = lru_gen_mm_walk_enabled();

	if (enable_core == cur_core && enable_walk == cur_walk)
		goto unlock;

	/* Always stop and drain PT walkers before disabling walk or core. */
	if (cur_walk && !enable_walk) {
		static_branch_disable(&lru_gen_mm_walk_key);
		lru_gen_drain_all_mm_walkers();
		lru_gen_reset_all_mm_states();
	}

	if (enable_core && !cur_core) {
		static_branch_enable(&lru_gen_enabled_key);
		lru_add_drain_all();
		lru_gen_migrate_all_lruvecs(true);
		lru_add_drain_all();
	} else if (!enable_core && cur_core) {
		lru_add_drain_all();
		lru_gen_migrate_all_lruvecs(false);
		lru_add_drain_all();
		static_branch_disable(&lru_gen_enabled_key);
	}

	/* Enable PT walks only after core MGLRU is active and cursors reset. */
	if (enable_walk && !cur_walk) {
		if (cur_core)
			lru_gen_reset_all_mm_states();
		static_branch_enable(&lru_gen_mm_walk_key);
	}

unlock:
	mutex_unlock(&lru_gen_state_lock);
}

/******************************************************************************
 *                          sysfs interface
 ******************************************************************************/

static ssize_t show_min_ttl(struct kobject *kobj,
			    struct kobj_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%u\n",
			  jiffies_to_msecs(READ_ONCE(lru_gen_min_ttl)));
}

static ssize_t store_min_ttl(struct kobject *kobj,
			     struct kobj_attribute *attr,
			     const char *buf, size_t len)
{
	unsigned int msecs;

	if (kstrtouint(buf, 0, &msecs))
		return -EINVAL;

	WRITE_ONCE(lru_gen_min_ttl, msecs_to_jiffies(msecs));

	return len;
}

static struct kobj_attribute lru_gen_min_ttl_attr =
	__ATTR(min_ttl_ms, 0644, show_min_ttl, store_min_ttl);

static ssize_t show_enabled(struct kobject *kobj,
			    struct kobj_attribute *attr, char *buf)
{
	unsigned int caps = 0;

	if (lru_gen_enabled())
		caps |= BIT(LRU_GEN_CORE);
	if (lru_gen_mm_walk_enabled())
		caps |= BIT(LRU_GEN_MM_WALK);

	return sysfs_emit(buf, "0x%04x\n", caps);
}

static ssize_t store_enabled(struct kobject *kobj,
			     struct kobj_attribute *attr,
			     const char *buf, size_t len)
{
	long caps;

	if (!len)
		return -EINVAL;

	if (tolower(*buf) == 'n')
		caps = 0;
	else if (tolower(*buf) == 'y')
		caps = LRU_GEN_PHASE3A_CAPS_MASK;
	else if (kstrtol(buf, 0, &caps))
		return -EINVAL;

	if (caps < 0 || (caps & ~LRU_GEN_CAPS_MASK))
		return -EINVAL;

	/*
	 * Non-leaf young bit (0x4) requires HW AF updates (not available on
	 * !CONFIG_ARM64_HW_AFDBM) and remains unsupported.
	 */
	if (caps & ~LRU_GEN_PHASE3A_CAPS_MASK) {
		pr_info_once("lru_gen: caps 0x%lx not supported\n", caps);
		return -EOPNOTSUPP;
	}

	/* LRU_GEN_MM_WALK (0x2) cannot be enabled without LRU_GEN_CORE (0x1). */
	if (caps && !(caps & BIT(LRU_GEN_CORE)))
		return -EINVAL;

	lru_gen_change_state((unsigned int)caps);

	return len;
}

static struct kobj_attribute lru_gen_enabled_attr =
	__ATTR(enabled, 0644, show_enabled, store_enabled);

static struct attribute *lru_gen_attrs[] = {
	&lru_gen_min_ttl_attr.attr,
	&lru_gen_enabled_attr.attr,
	NULL
};

static struct attribute_group lru_gen_attr_group = {
	.name = "lru_gen",
	.attrs = lru_gen_attrs,
};

/******************************************************************************
 *                          debugfs interface
 ******************************************************************************/

#ifdef CONFIG_DEBUG_FS
static void lru_gen_show_lruvec(struct seq_file *m,
				struct mem_cgroup *memcg,
				struct zone *zone)
{
	struct lruvec *lruvec = lru_gen_get_lruvec(memcg, zone);
	struct lru_gen_mm_list *mm_list = lru_gen_get_mm_list(memcg);
	unsigned long max_seq, min_seq;
	unsigned long timestamps[MAX_NR_GENS];
	long nr_pages[MAX_NR_GENS][ANON_AND_FILE];
	unsigned long nr_mms;
	unsigned long leaf_total, leaf_old, leaf_young;
	unsigned long look_calls, look_young;
	unsigned long seq;
	bool enabled;
	int gen;

	lruvec_lock_irq(lruvec);
	max_seq = lruvec->lrugen.max_seq;
	min_seq = min(lruvec->lrugen.min_seq[0], lruvec->lrugen.min_seq[1]);
	enabled = lruvec->lrugen.enabled;
	for (gen = 0; gen < MAX_NR_GENS; gen++) {
		timestamps[gen] = lruvec->lrugen.timestamps[gen];
		nr_pages[gen][0] = lruvec->lrugen.nr_pages[gen][0];
		nr_pages[gen][1] = lruvec->lrugen.nr_pages[gen][1];
	}
	lruvec_unlock_irq(lruvec);

	spin_lock(&mm_list->lock);
	nr_mms = mm_list->nr_mms;
	spin_unlock(&mm_list->lock);

	leaf_total = atomic_long_read(&lruvec->mm_state.stats[MM_LEAF_TOTAL]);
	leaf_old = atomic_long_read(&lruvec->mm_state.stats[MM_LEAF_OLD]);
	leaf_young = atomic_long_read(&lruvec->mm_state.stats[MM_LEAF_YOUNG]);
	look_calls = atomic_long_read(&lruvec->mm_state.stats[MM_LOOK_AROUND]);
	look_young = atomic_long_read(&lruvec->mm_state.stats[MM_LOOK_AROUND_YOUNG]);

	seq_printf(m, " node %5d zone %2d (%s) mms %lu enabled %d walk %lu/%lu/%lu look %lu/%lu\n",
		   zone_to_nid(zone), zone_id(zone), zone->name,
		   nr_mms, enabled, leaf_young, leaf_old, leaf_total,
		   look_young, look_calls);

	for (seq = min_seq; seq <= max_seq && seq - min_seq < MAX_NR_GENS; seq++) {
		unsigned int age_ms;

		gen = lru_gen_from_seq(seq);
		age_ms = jiffies_to_msecs(jiffies - timestamps[gen]);
		seq_printf(m, " %10lu %10u %10ld %10ld\n",
			   seq, age_ms, nr_pages[gen][0], nr_pages[gen][1]);
	}
}

static int lru_gen_show(struct seq_file *m, void *v)
{
	struct zone *zone;

#ifdef CONFIG_MEMCG
	if (!mem_cgroup_disabled()) {
		struct mem_cgroup *memcg = NULL;
		char path[256];

		while ((memcg = mem_cgroup_iter(NULL, memcg, NULL)) != NULL) {
			struct cgroup *cgrp = memcg->css.cgroup;
			int sz = -1;

			if (cgrp && cgrp->kn)
				sz = cgroup_path(cgrp, path, sizeof(path));
			if (sz < 0 || sz >= sizeof(path))
				strlcpy(path, "<unknown>", sizeof(path));

			seq_printf(m, "memcg %5d %s\n", memcg->id.id, path);

			for_each_populated_zone(zone)
				lru_gen_show_lruvec(m, memcg, zone);
		}
		return 0;
	}
#endif

	seq_puts(m, "memcg     0 /\n");
	for_each_populated_zone(zone)
		lru_gen_show_lruvec(m, NULL, zone);

	return 0;
}

static int lru_gen_run_aging_cmd(struct lruvec *lruvec, unsigned long seq,
				 bool can_swap)
{
	if (!try_to_inc_max_seq(lruvec, seq, can_swap, true, true))
		return -EINVAL;

	return 0;
}

static int lru_gen_run_eviction_cmd(struct lruvec *lruvec,
				    struct mem_cgroup *memcg,
				    unsigned long seq,
				    int swappiness, unsigned long nr_to_reclaim)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	struct scan_control sc = {
		.nr_to_reclaim = max(nr_to_reclaim, (unsigned long)SWAP_CLUSTER_MAX),
		.gfp_mask = GFP_KERNEL,
		.target_mem_cgroup = memcg,
		.priority = DEF_PRIORITY,
		.may_writepage = 1,
		.may_unmap = 1,
		.may_swap = swappiness > 0,
		.may_thrash = 1,
		.ignore_min_ttl = 1,
	};
	bool can_swap = sc.may_swap && get_nr_swap_pages() > 0;
	int iter;

	if (swappiness < 0 || swappiness > 200)
		return -EINVAL;

	for (iter = 0; iter < 128 && sc.nr_reclaimed < sc.nr_to_reclaim; iter++) {
		unsigned long min_seq;
		unsigned long batch_scanned = 0;
		unsigned long reclaimed;
		int type;

		lruvec_lock_irq(lruvec);
		if (!lrugen->enabled) {
			lruvec_unlock_irq(lruvec);
			return -EINVAL;
		}
		try_to_inc_min_seq_empty_locked(lruvec);
		min_seq = can_swap ? min(lrugen->min_seq[0], lrugen->min_seq[1]) :
				     lrugen->min_seq[1];
		if (min_seq > seq) {
			lruvec_unlock_irq(lruvec);
			break;
		}
		type = get_type_to_scan(lruvec, swappiness, &sc, can_swap);
		lruvec_unlock_irq(lruvec);

		if (type < 0)
			break;

		reclaimed = evict_pages(lruvec, &sc, type, &batch_scanned);
		sc.nr_reclaimed += reclaimed;

		if (!reclaimed && !batch_scanned)
			break;
		if (fatal_signal_pending(current))
			break;
		cond_resched();
	}

	return 0;
}

/*
 * Debugfs manual aging/eviction trigger (Phase 2, zone-scoped):
 *   + <memcg_id> <nid> <zid> <max_seq> [can_swap]
 *   - <memcg_id> <nid> <zid> <min_seq> [swappiness [nr_to_reclaim]]
 */
static ssize_t lru_gen_write(struct file *file, const char __user *src,
			     size_t len, loff_t *pos)
{
	char buf[128];
	char cmd;
	unsigned int memcg_id;
	int nid, zid;
	unsigned long seq;
	unsigned long opt1 = 0, opt2 = SWAP_CLUSTER_MAX;
	struct zone *zone;
	struct mem_cgroup *memcg = NULL;
	struct lruvec *lruvec;
	int n, ret;

	if (!lru_gen_enabled())
		return -EINVAL;

	if (!len || len >= sizeof(buf))
		return -EINVAL;

	if (copy_from_user(buf, src, len))
		return -EFAULT;
	buf[len] = '\0';

	n = sscanf(strim(buf), "%c %u %d %d %lu %lu %lu",
		   &cmd, &memcg_id, &nid, &zid, &seq, &opt1, &opt2);
	if (n < 5 || (cmd != '+' && cmd != '-'))
		return -EINVAL;

	if (nid < 0 || nid >= nr_node_ids || !node_online(nid))
		return -EINVAL;
	if (zid < 0 || zid >= MAX_NR_ZONES)
		return -EINVAL;

	zone = NODE_DATA(nid)->node_zones + zid;
	if (!populated_zone(zone))
		return -EINVAL;

#ifdef CONFIG_MEMCG
	if (!mem_cgroup_disabled()) {
		if (memcg_id > MEM_CGROUP_ID_MAX)
			return -EINVAL;

		rcu_read_lock();
		memcg = mem_cgroup_from_id(memcg_id);
		if (memcg && (!memcg->nodeinfo[nid] || !css_tryget(&memcg->css)))
			memcg = NULL;
		rcu_read_unlock();

		if (!memcg)
			return -EINVAL;
	} else if (memcg_id != 0) {
		return -EINVAL;
	}
#else
	if (memcg_id != 0)
		return -EINVAL;
#endif

	lruvec = lru_gen_get_lruvec(memcg, zone);

	if (cmd == '+') {
		bool can_swap = (n >= 6) ? !!opt1 : (get_nr_swap_pages() > 0);

		ret = lru_gen_run_aging_cmd(lruvec, seq, can_swap);
	} else {
		int swappiness = (n >= 6) ? (int)opt1 : mem_cgroup_swappiness(memcg);
		unsigned long nr = (n >= 7) ? opt2 : SWAP_CLUSTER_MAX;

		ret = lru_gen_run_eviction_cmd(lruvec, memcg, seq, swappiness,
					       nr);
	}

#ifdef CONFIG_MEMCG
	if (memcg)
		css_put(&memcg->css);
#endif

	return ret ? ret : len;
}

static int lru_gen_open(struct inode *inode, struct file *file)
{
	return single_open(file, lru_gen_show, inode->i_private);
}

static const struct file_operations lru_gen_debugfs_fops = {
	.open		= lru_gen_open,
	.read		= seq_read,
	.write		= lru_gen_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};
#endif /* CONFIG_DEBUG_FS */

static int __init init_lru_gen(void)
{
	if (IS_ENABLED(CONFIG_LRU_GEN_ENABLED))
		lru_gen_change_state(LRU_GEN_PHASE3A_CAPS_MASK);

	if (sysfs_create_group(mm_kobj, &lru_gen_attr_group))
		pr_err("lru_gen: failed to create sysfs group\n");

#ifdef CONFIG_DEBUG_FS
	if (!debugfs_create_file("lru_gen", 0644, NULL, NULL,
				 &lru_gen_debugfs_fops))
		pr_err("lru_gen: failed to create debugfs entry\n");
#endif

	return 0;
}
late_initcall(init_lru_gen);
