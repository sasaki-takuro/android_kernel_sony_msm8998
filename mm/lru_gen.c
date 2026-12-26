/*
 * mm/lru_gen.c - Multi-Gen LRU (zone-based minimal backport for Linux 4.4)
 *
 * Phase 1 skeleton:
 * - Static key (default OFF) and minimum TTL state
 * - Zone-scoped lruvec generation state and per-zone memcg_lru lists
 * - mm_struct / mm_list lifecycle across all zones (including 2-zone systems
 *   such as ZONE_DMA + ZONE_NORMAL)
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
#include <linux/log2.h>

DEFINE_STATIC_KEY_FALSE(lru_gen_enabled_key);
EXPORT_SYMBOL_GPL(lru_gen_enabled_key);

/* Minimum thrashing protection window in jiffies (default 0 = disabled). */
unsigned long lru_gen_min_ttl __read_mostly;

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

void lru_gen_init_zone(struct zone *zone)
{
	BUILD_BUG_ON(LRU_GEN_WIDTH != 3);
	BUILD_BUG_ON(LRU_REFS_WIDTH != MAX_NR_TIERS - 2);
	BUILD_BUG_ON(LRU_GEN_MASK == 0 || LRU_REFS_MASK == 0);
	BUILD_BUG_ON((LRU_GEN_MASK & LRU_REFS_MASK) != 0);

#ifdef CONFIG_MEMCG
	{
		int gen;

		spin_lock_init(&zone->memcg_lru.lock);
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
	int gen, type;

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

#ifdef CONFIG_MEMCG
	INIT_LIST_HEAD(&lrugen->list);
	lrugen->gen = 0;
	lrugen->on_memcg_lru = false;
#endif

	mm_state->seq = MIN_NR_GENS;
	mm_state->head = &global_mm_list.fifo;
	mm_state->tail = &global_mm_list.fifo;
	init_waitqueue_head(&mm_state->wait);
	mm_state->nr_walkers = 0;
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

		if (mm_state->head == &mm->lru_gen.list)
			mm_state->head = mm_state->head->next;
		if (mm_state->tail == &mm->lru_gen.list)
			mm_state->tail = mm_state->tail->prev;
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

	for_each_zone(zone) {
		struct lruvec *lruvec = mem_cgroup_zone_lruvec(zone, memcg);
		struct lru_gen_struct *lrugen = &lruvec->lrugen;
		int gen = lru_gen_from_seq(lrugen->max_seq);

		spin_lock(&zone->memcg_lru.lock);
		if (!lrugen->on_memcg_lru) {
			lrugen->gen = gen;
			list_add_tail(&lrugen->list,
				      &zone->memcg_lru.fifo[gen]);
			lrugen->on_memcg_lru = true;
			zone->memcg_lru.nr_memcgs++;
		}
		spin_unlock(&zone->memcg_lru.lock);
	}
}

void lru_gen_offline_memcg(struct mem_cgroup *memcg)
{
	/*
	 * Keep offline memcg lruvecs linked in zone->memcg_lru until
	 * css_released so any remaining pages can still be reclaimed in
	 * Phase 2.
	 */
}

static void lru_gen_unlink_memcg_zone(struct mem_cgroup *memcg,
				      struct zone *zone)
{
	struct lruvec *lruvec = mem_cgroup_zone_lruvec(zone, memcg);
	struct lru_gen_struct *lrugen = &lruvec->lrugen;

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
