#ifndef LINUX_MM_INLINE_H
#define LINUX_MM_INLINE_H

#include <linux/huge_mm.h>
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

static inline bool lru_gen_is_active(struct lruvec *lruvec, int gen)
{
	unsigned long max_seq = lruvec->lrugen.max_seq;

	VM_BUG_ON(gen >= MAX_NR_GENS);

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

static __always_inline bool lru_gen_add_page(struct lruvec *lruvec,
					     struct page *page,
					     bool reclaiming)
{
	if (!lru_gen_enabled())
		return false;

	/*
	 * Phase 1 stub: core aging/eviction is not active yet. Returning false
	 * keeps pages on the standard LRU lists and preserves all zone/memcg
	 * LRU counters unchanged.
	 */
	return false;
}

static __always_inline bool lru_gen_del_page(struct lruvec *lruvec,
					     struct page *page,
					     bool reclaiming)
{
	if (!lru_gen_enabled())
		return false;

	/*
	 * Phase 1 stub: pages are not yet placed on lrugen->lists, so fall
	 * back to the standard LRU deletion path.
	 */
	return false;
}

static __always_inline bool lru_gen_mark_page_accessed(struct page *page)
{
	if (!lru_gen_enabled())
		return false;

	/* Phase 1 stub: keep legacy mark_page_accessed() behavior. */
	return false;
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

static __always_inline bool lru_gen_add_page(struct lruvec *lruvec,
					     struct page *page,
					     bool reclaiming)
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
