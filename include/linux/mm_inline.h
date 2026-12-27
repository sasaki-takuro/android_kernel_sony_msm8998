#ifndef LINUX_MM_INLINE_H
#define LINUX_MM_INLINE_H

#include <linux/huge_mm.h>
#include <linux/log2.h>
#include <linux/swap.h>

/**
 * page_is_file_cache - should the page be on a file LRU or anon LRU?
 * @page: the page to test
 *
 * Returns 1 if @page is page cache page backed by a regular filesystem,
 * or 0 if @page is anonymous, tmpfs or otherwise ram or swap backed.
 * Used by functions that manipulate the LRU lists, to sort a page
 * onto the right LRU list.
 *
 * We would like to get this info without a page flag, but the state
 * needs to survive until the page is last deleted from the LRU, which
 * could be as far down as __page_cache_release.
 */
static inline int page_is_file_cache(struct page *page)
{
	return !PageSwapBacked(page);
}

#ifdef CONFIG_LRU_GEN

static inline int lru_gen_from_seq(unsigned long seq)
{
	return seq % MAX_NR_GENS;
}

static inline int lru_hist_from_seq(unsigned long seq)
{
	return seq % NR_HIST_GENS;
}

static inline bool lru_gen_is_active(struct lruvec *lruvec, int gen)
{
	unsigned long max_seq = lruvec->lrugen.max_seq;

	VM_BUG_ON((unsigned int)gen >= MAX_NR_GENS);

	return gen == lru_gen_from_seq(max_seq) ||
	       gen == lru_gen_from_seq(max_seq - 1);
}

static inline int page_lru_gen(struct page *page)
{
	unsigned long flags = READ_ONCE(page->flags);

	return ((flags & LRU_GEN_MASK) >> LRU_GEN_PGOFF) - 1;
}

static inline int page_lru_refs(struct page *page)
{
	unsigned long flags = READ_ONCE(page->flags);

	return (flags & LRU_REFS_MASK) >> LRU_REFS_PGOFF;
}

static inline int lru_gen_page_refs(struct page *page)
{
	unsigned long flags = READ_ONCE(page->flags);

	if (!(flags & BIT(PG_workingset)))
		return 0;

	return ((flags & LRU_REFS_MASK) >> LRU_REFS_PGOFF) + 1;
}

static inline int lru_tier_from_refs(int refs)
{
	VM_WARN_ON_ONCE(refs < 0 || refs > BIT(LRU_REFS_WIDTH));

	return order_base_2(refs + 1);
}

static inline void lru_gen_set_gen(struct page *page, int gen)
{
	unsigned long old_flags, new_flags;

	VM_BUG_ON_PAGE((unsigned int)gen >= MAX_NR_GENS, page);

	old_flags = READ_ONCE(page->flags);
	for (;;) {
		unsigned long prev;

		new_flags = (old_flags & ~(LRU_GEN_MASK | BIT(PG_active))) |
			    ((unsigned long)(gen + 1) << LRU_GEN_PGOFF);
		prev = cmpxchg(&page->flags, old_flags, new_flags);
		if (prev == old_flags)
			break;
		old_flags = prev;
	}
}

static inline void lru_gen_promote_gen(struct page *page, int gen)
{
	unsigned long old_flags, new_flags;

	VM_BUG_ON_PAGE((unsigned int)gen >= MAX_NR_GENS, page);

	old_flags = READ_ONCE(page->flags);
	for (;;) {
		unsigned long prev;

		new_flags = (old_flags & ~(LRU_GEN_MASK | LRU_REFS_MASK |
					   BIT(PG_active))) |
			    ((unsigned long)(gen + 1) << LRU_GEN_PGOFF);
		prev = cmpxchg(&page->flags, old_flags, new_flags);
		if (prev == old_flags)
			break;
		old_flags = prev;
	}
}

static inline void lru_gen_clear_gen(struct page *page)
{
	unsigned long old_flags, new_flags;

	old_flags = READ_ONCE(page->flags);
	for (;;) {
		unsigned long prev;

		new_flags = old_flags & ~LRU_GEN_MASK;
		if (new_flags == old_flags)
			break;
		prev = cmpxchg(&page->flags, old_flags, new_flags);
		if (prev == old_flags)
			break;
		old_flags = prev;
	}
}

static inline void lru_gen_clear_refs(struct page *page)
{
	unsigned long old_flags, new_flags;

	old_flags = READ_ONCE(page->flags);
	for (;;) {
		unsigned long prev;

		new_flags = old_flags & ~(BIT(PG_referenced) |
					  BIT(PG_workingset) |
					  LRU_REFS_MASK);
		if (new_flags == old_flags)
			break;
		prev = cmpxchg(&page->flags, old_flags, new_flags);
		if (prev == old_flags)
			break;
		old_flags = prev;
	}
}

static inline void lru_gen_update_size(struct lruvec *lruvec, struct page *page,
				       int old_gen, int new_gen)
{
	int type = page_is_file_cache(page);
	int delta = hpage_nr_pages(page);
	enum lru_list lru = type * LRU_FILE;
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	struct zone *zone = lruvec_zone(lruvec);

	VM_BUG_ON_PAGE(old_gen != -1 && (unsigned int)old_gen >= MAX_NR_GENS, page);
	VM_BUG_ON_PAGE(new_gen != -1 && (unsigned int)new_gen >= MAX_NR_GENS, page);
	VM_BUG_ON_PAGE(old_gen == -1 && new_gen == -1, page);

	/* Adding a page into MGLRU. */
	if (old_gen < 0) {
		if (lru_gen_is_active(lruvec, new_gen))
			lru += LRU_ACTIVE;
		lrugen->nr_pages[new_gen][type] += delta;
		mem_cgroup_update_lru_size(lruvec, lru, delta);
		__mod_zone_page_state(zone, NR_LRU_BASE + lru, delta);
		return;
	}

	/* Removing a page from MGLRU. */
	if (new_gen < 0) {
		if (lru_gen_is_active(lruvec, old_gen))
			lru += LRU_ACTIVE;
		lrugen->nr_pages[old_gen][type] -= delta;
		VM_BUG_ON_PAGE(lrugen->nr_pages[old_gen][type] < 0, page);
		mem_cgroup_update_lru_size(lruvec, lru, -delta);
		__mod_zone_page_state(zone, NR_LRU_BASE + lru, -delta);
		return;
	}

	/* Moving a page between generations within MGLRU. */
	lrugen->nr_pages[old_gen][type] -= delta;
	VM_BUG_ON_PAGE(lrugen->nr_pages[old_gen][type] < 0, page);
	lrugen->nr_pages[new_gen][type] += delta;

	if (lru_gen_is_active(lruvec, old_gen) ==
	    lru_gen_is_active(lruvec, new_gen))
		return;

	if (lru_gen_is_active(lruvec, new_gen)) {
		mem_cgroup_update_lru_size(lruvec, lru, -delta);
		mem_cgroup_update_lru_size(lruvec, lru + LRU_ACTIVE, delta);
		__mod_zone_page_state(zone, NR_LRU_BASE + lru, -delta);
		__mod_zone_page_state(zone, NR_LRU_BASE + lru + LRU_ACTIVE, delta);
	} else {
		mem_cgroup_update_lru_size(lruvec, lru + LRU_ACTIVE, -delta);
		mem_cgroup_update_lru_size(lruvec, lru, delta);
		__mod_zone_page_state(zone, NR_LRU_BASE + lru + LRU_ACTIVE, -delta);
		__mod_zone_page_state(zone, NR_LRU_BASE + lru, delta);
	}
}

static __always_inline void lru_gen_add_page_seq(struct lruvec *lruvec,
						 struct page *page,
						 unsigned long seq,
						 bool tail)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	int type = page_is_file_cache(page);
	int gen;

	if (seq > lrugen->max_seq)
		seq = lrugen->max_seq;
	else if (seq < lrugen->min_seq[type])
		seq = lrugen->min_seq[type];

	gen = lru_gen_from_seq(seq);

	VM_BUG_ON_PAGE(page_lru_gen(page) >= 0, page);
	lru_gen_set_gen(page, gen);
	lru_gen_update_size(lruvec, page, -1, gen);

	if (tail)
		list_add_tail(&page->lru, &lrugen->lists[gen][type]);
	else
		list_add(&page->lru, &lrugen->lists[gen][type]);
}

static __always_inline bool lru_gen_add_page(struct lruvec *lruvec,
					     struct page *page,
					     bool reclaiming)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	int type = page_is_file_cache(page);
	unsigned long seq;

	if (!lru_gen_enabled())
		return false;

	if (PageUnevictable(page))
		return false;

	if (!lrugen->enabled)
		return false;

	if (PageActive(page))
		seq = lrugen->max_seq;
	else if (PageReclaim(page) && (PageDirty(page) || PageWriteback(page)))
		seq = lrugen->min_seq[type] + 1;
	else if (reclaiming)
		seq = (type == 0 && !PageSwapCache(page)) ?
		      lrugen->min_seq[type] + 1 : lrugen->min_seq[type];
	else
		seq = lrugen->max_seq;

	lru_gen_add_page_seq(lruvec, page, seq, reclaiming);
	return true;
}

static __always_inline bool lru_gen_putback_page(struct lruvec *lruvec,
						 struct page *page)
{
	struct lru_gen_struct *lrugen = &lruvec->lrugen;
	int type = page_is_file_cache(page);
	unsigned long seq;

	if (!lru_gen_enabled())
		return false;

	if (PageUnevictable(page))
		return false;

	if (!lrugen->enabled)
		return false;

	/*
	 * Pages promoted by shrink_page_list() (activate_locked) go to
	 * max_seq; all other unfreeable pages (dirty, writeback, locked,
	 * pinned) move to min_seq + 1 (clamped to max_seq) so min_seq
	 * drains monotonically without livelocking.
	 */
	if (PageActive(page))
		seq = lrugen->max_seq;
	else
		seq = lrugen->min_seq[type] + 1;

	lru_gen_add_page_seq(lruvec, page, seq, false);
	return true;
}

static __always_inline bool lru_gen_del_page(struct lruvec *lruvec,
					     struct page *page,
					     bool reclaiming)
{
	int gen;

	if (!lru_gen_enabled())
		return false;

	gen = page_lru_gen(page);
	if (gen < 0)
		return false;

	VM_BUG_ON_PAGE(PageActive(page), page);
	VM_BUG_ON_PAGE(PageUnevictable(page), page);

	lru_gen_clear_gen(page);
	lru_gen_update_size(lruvec, page, gen, -1);
	list_del(&page->lru);

	return true;
}

static __always_inline bool lru_gen_mark_page_accessed(struct page *page)
{
	unsigned long old_flags, new_flags;

	if (!lru_gen_enabled())
		return false;

	if (PageUnevictable(page))
		return true;

	if (!PageReferenced(page)) {
		SetPageReferenced(page);
		return true;
	}

	if (!PageWorkingset(page)) {
		SetPageWorkingset(page);
		return true;
	}

	old_flags = READ_ONCE(page->flags);
	for (;;) {
		unsigned long prev;

		new_flags = old_flags & LRU_REFS_MASK;
		if (new_flags == LRU_REFS_MASK)
			break;

		new_flags += BIT(LRU_REFS_PGOFF);
		new_flags |= old_flags & ~LRU_REFS_MASK;

		prev = cmpxchg(&page->flags, old_flags, new_flags);
		if (prev == old_flags)
			break;
		old_flags = prev;
	}

	return true;
}

#else /* !CONFIG_LRU_GEN */

static inline int page_lru_gen(struct page *page)
{
	return -1;
}

static inline int page_lru_refs(struct page *page)
{
	return 0;
}

static inline void lru_gen_clear_refs(struct page *page)
{
}

static __always_inline bool lru_gen_add_page(struct lruvec *lruvec,
					     struct page *page,
					     bool reclaiming)
{
	return false;
}

static __always_inline bool lru_gen_putback_page(struct lruvec *lruvec,
						 struct page *page)
{
	return false;
}

static __always_inline bool lru_gen_del_page(struct lruvec *lruvec,
					     struct page *page,
					     bool reclaiming)
{
	return false;
}

static __always_inline bool lru_gen_mark_page_accessed(struct page *page)
{
	return false;
}

#endif /* CONFIG_LRU_GEN */

static __always_inline void add_page_to_lru_list(struct page *page,
				struct lruvec *lruvec, enum lru_list lru)
{
	int nr_pages = hpage_nr_pages(page);

	if (lru_gen_add_page(lruvec, page, false))
		return;

	mem_cgroup_update_lru_size(lruvec, lru, nr_pages);
	list_add(&page->lru, &lruvec->lists[lru]);
	__mod_zone_page_state(lruvec_zone(lruvec), NR_LRU_BASE + lru, nr_pages);
}

static __always_inline void add_page_to_lru_list_tail(struct page *page,
				struct lruvec *lruvec, enum lru_list lru)
{
	int nr_pages = hpage_nr_pages(page);

	if (lru_gen_add_page(lruvec, page, true))
		return;

	mem_cgroup_update_lru_size(lruvec, lru, nr_pages);
	list_add_tail(&page->lru, &lruvec->lists[lru]);
	__mod_zone_page_state(lruvec_zone(lruvec), NR_LRU_BASE + lru, nr_pages);
}

static __always_inline void del_page_from_lru_list(struct page *page,
				struct lruvec *lruvec, enum lru_list lru)
{
	int nr_pages = hpage_nr_pages(page);

	if (lru_gen_del_page(lruvec, page, false))
		return;

	mem_cgroup_update_lru_size(lruvec, lru, -nr_pages);
	list_del(&page->lru);
	__mod_zone_page_state(lruvec_zone(lruvec), NR_LRU_BASE + lru, -nr_pages);
}

/**
 * page_lru_base_type - which LRU list type should a page be on?
 * @page: the page to test
 *
 * Used for LRU list index arithmetic.
 *
 * Returns the base LRU type - file or anon - @page should be on.
 */
static inline enum lru_list page_lru_base_type(struct page *page)
{
	if (page_is_file_cache(page))
		return LRU_INACTIVE_FILE;
	return LRU_INACTIVE_ANON;
}

/**
 * page_off_lru - which LRU list was page on? clearing its lru flags.
 * @page: the page to test
 *
 * Returns the LRU list a page was on, as an index into the array of LRU
 * lists; and clears its Unevictable or Active flags, ready for freeing.
 */
static __always_inline enum lru_list page_off_lru(struct page *page)
{
	enum lru_list lru;

	if (PageUnevictable(page)) {
		__ClearPageUnevictable(page);
		lru = LRU_UNEVICTABLE;
	} else {
		lru = page_lru_base_type(page);
		if (PageActive(page)) {
			__ClearPageActive(page);
			lru += LRU_ACTIVE;
		}
	}
	return lru;
}

/**
 * page_lru - which LRU list should a page be on?
 * @page: the page to test
 *
 * Returns the LRU list a page should be on, as an index
 * into the array of LRU lists.
 */
static __always_inline enum lru_list page_lru(struct page *page)
{
	enum lru_list lru;

	if (PageUnevictable(page))
		lru = LRU_UNEVICTABLE;
	else {
		lru = page_lru_base_type(page);
		if (PageActive(page))
			lru += LRU_ACTIVE;
	}
	return lru;
}

#endif
