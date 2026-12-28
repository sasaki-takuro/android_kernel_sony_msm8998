/*
 * Workingset detection
 *
 * Copyright (C) 2013 Red Hat, Inc., Johannes Weiner
 */

#include <linux/memcontrol.h>
#include <linux/writeback.h>
#include <linux/pagemap.h>
#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/swap.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>

/*
 *		Double CLOCK lists
 *
 * Per zone, two clock lists are maintained for file pages: the
 * inactive and the active list.  Freshly faulted pages start out at
 * the head of the inactive list and page reclaim scans pages from the
 * tail.  Pages that are accessed multiple times on the inactive list
 * are promoted to the active list, to protect them from reclaim,
 * whereas active pages are demoted to the inactive list when the
 * active list grows too big.
 *
 *   fault ------------------------+
 *                                 |
 *              +--------------+   |            +-------------+
 *   reclaim <- |   inactive   | <-+-- demotion |    active   | <--+
 *              +--------------+                +-------------+    |
 *                     |                                           |
 *                     +-------------- promotion ------------------+
 *
 *
 *		Access frequency and refault distance
 *
 * A workload is thrashing when its pages are frequently used but they
 * are evicted from the inactive list every time before another access
 * would have promoted them to the active list.
 *
 * In cases where the average access distance between thrashing pages
 * is bigger than the size of memory there is nothing that can be
 * done - the thrashing set could never fit into memory under any
 * circumstance.
 *
 * However, the average access distance could be bigger than the
 * inactive list, yet smaller than the size of memory.  In this case,
 * the set could fit into memory if it weren't for the currently
 * active pages - which may be used more, hopefully less frequently:
 *
 *      +-memory available to cache-+
 *      |                           |
 *      +-inactive------+-active----+
 *  a b | c d e f g h i | J K L M N |
 *      +---------------+-----------+
 *
 * It is prohibitively expensive to accurately track access frequency
 * of pages.  But a reasonable approximation can be made to measure
 * thrashing on the inactive list, after which refaulting pages can be
 * activated optimistically to compete with the existing active pages.
 *
 * Approximating inactive page access frequency - Observations:
 *
 * 1. When a page is accessed for the first time, it is added to the
 *    head of the inactive list, slides every existing inactive page
 *    towards the tail by one slot, and pushes the current tail page
 *    out of memory.
 *
 * 2. When a page is accessed for the second time, it is promoted to
 *    the active list, shrinking the inactive list by one slot.  This
 *    also slides all inactive pages that were faulted into the cache
 *    more recently than the activated page towards the tail of the
 *    inactive list.
 *
 * Thus:
 *
 * 1. The sum of evictions and activations between any two points in
 *    time indicate the minimum number of inactive pages accessed in
 *    between.
 *
 * 2. Moving one inactive page N page slots towards the tail of the
 *    list requires at least N inactive page accesses.
 *
 * Combining these:
 *
 * 1. When a page is finally evicted from memory, the number of
 *    inactive pages accessed while the page was in cache is at least
 *    the number of page slots on the inactive list.
 *
 * 2. In addition, measuring the sum of evictions and activations (E)
 *    at the time of a page's eviction, and comparing it to another
 *    reading (R) at the time the page faults back into memory tells
 *    the minimum number of accesses while the page was not cached.
 *    This is called the refault distance.
 *
 * Because the first access of the page was the fault and the second
 * access the refault, we combine the in-cache distance with the
 * out-of-cache distance to get the complete minimum access distance
 * of this page:
 *
 *      NR_inactive + (R - E)
 *
 * And knowing the minimum access distance of a page, we can easily
 * tell if the page would be able to stay in cache assuming all page
 * slots in the cache were available:
 *
 *   NR_inactive + (R - E) <= NR_inactive + NR_active
 *
 * which can be further simplified to
 *
 *   (R - E) <= NR_active
 *
 * Put into words, the refault distance (out-of-cache) can be seen as
 * a deficit in inactive list space (in-cache).  If the inactive list
 * had (R - E) more page slots, the page would not have been evicted
 * in between accesses, but activated instead.  And on a full system,
 * the only thing eating into inactive list space is active pages.
 *
 *
 *		Activating refaulting pages
 *
 * All that is known about the active list is that the pages have been
 * accessed more than once in the past.  This means that at any given
 * time there is actually a good chance that pages on the active list
 * are no longer in active use.
 *
 * So when a refault distance of (R - E) is observed and there are at
 * least (R - E) active pages, the refaulting page is activated
 * optimistically in the hope that (R - E) active pages are actually
 * used less frequently than the refaulting page - or even not used at
 * all anymore.
 *
 * If this is wrong and demotion kicks in, the pages which are truly
 * used more frequently will be reactivated while the less frequently
 * used once will be evicted from memory.
 *
 * But if this is right, the stale pages will be pushed out of memory
 * and the used pages get to stay in cache.
 *
 *
 *		Implementation
 *
 * For each zone's file LRU lists, a counter for inactive evictions
 * and activations is maintained (zone->inactive_age).
 *
 * On eviction, a snapshot of this counter (along with some bits to
 * identify the zone) is stored in the now empty page cache radix tree
 * slot of the evicted page.  This is called a shadow entry.
 *
 * On cache misses for which there are shadow entries, an eligible
 * refault distance will immediately activate the refaulting page.
 */

#ifdef CONFIG_LRU_GEN
/*
 * Reserve 1 tag bit immediately above RADIX_TREE_EXCEPTIONAL_SHIFT so legacy
 * shadows (tag=0) and MGLRU shadows (tag=1) never collide across runtime
 * enabled (0x0 <-> 0x1) transitions.
 */
#define SHADOW_TAG_SHIFT	1
#define LRU_GEN_TIER_SHIFT	2

#define LRU_GEN_SHADOW_META_BITS	\
	(RADIX_TREE_EXCEPTIONAL_SHIFT + SHADOW_TAG_SHIFT + \
	 ZONES_SHIFT + NODES_SHIFT + MEM_CGROUP_ID_SHIFT + LRU_GEN_TIER_SHIFT)
#define LRU_GEN_SHADOW_SEQ_MASK		(~0UL >> LRU_GEN_SHADOW_META_BITS)

static void *lru_gen_pack_shadow(unsigned long seq, int tier,
				 unsigned short memcgid, struct zone *zone)
{
	unsigned long entry = seq;

	BUILD_BUG_ON(MAX_NR_TIERS > (1U << LRU_GEN_TIER_SHIFT));
	BUILD_BUG_ON(BITS_PER_LONG <= LRU_GEN_SHADOW_META_BITS + 4);

	entry = (entry << LRU_GEN_TIER_SHIFT) |
		((unsigned long)tier & ((1UL << LRU_GEN_TIER_SHIFT) - 1));
#if MEM_CGROUP_ID_SHIFT > 0
	entry = (entry << MEM_CGROUP_ID_SHIFT) | memcgid;
#endif
	entry = (entry << NODES_SHIFT) | zone_to_nid(zone);
	entry = (entry << ZONES_SHIFT) | zone_idx(zone);
	entry = (entry << SHADOW_TAG_SHIFT) | 1UL;
	entry = (entry << RADIX_TREE_EXCEPTIONAL_SHIFT);

	return (void *)(entry | RADIX_TREE_EXCEPTIONAL_ENTRY);
}

static bool lru_gen_unpack_shadow(void *shadow, struct zone **zonep,
				  unsigned short *memcgidp, int *tierp,
				  unsigned long *seqp)
{
	unsigned long entry = (unsigned long)shadow;
	int zid, nid;

	entry >>= RADIX_TREE_EXCEPTIONAL_SHIFT;
	if (!(entry & 1UL))
		return false;
	entry >>= SHADOW_TAG_SHIFT;

	zid = entry & ((1UL << ZONES_SHIFT) - 1);
	entry >>= ZONES_SHIFT;
	nid = entry & ((1UL << NODES_SHIFT) - 1);
	entry >>= NODES_SHIFT;

	if (nid >= nr_node_ids || !node_online(nid) || zid >= MAX_NR_ZONES)
		return false;

#if MEM_CGROUP_ID_SHIFT > 0
	*memcgidp = entry & ((1UL << MEM_CGROUP_ID_SHIFT) - 1);
	entry >>= MEM_CGROUP_ID_SHIFT;
#else
	*memcgidp = 0;
#endif
	*tierp = entry & ((1UL << LRU_GEN_TIER_SHIFT) - 1);
	entry >>= LRU_GEN_TIER_SHIFT;

	*seqp = entry;
	*zonep = NODE_DATA(nid)->node_zones + zid;
	return true;
}

static void *lru_gen_eviction(struct page *page)
{
	struct zone *zone = page_zone(page);
	struct mem_cgroup *memcg = page_memcg(page);
	struct lruvec *lruvec;
	struct lru_gen_struct *lrugen;
	unsigned long min_seq;
	unsigned short memcgid = 0;
	int type = page_is_file_cache(page);
	int refs, tier, hist;

	if (!mem_cgroup_disabled()) {
		if (unlikely(!memcg))
			return NULL;
		memcgid = mem_cgroup_id(memcg);
	}

	lruvec = mem_cgroup_zone_lruvec(zone, memcg);
	lrugen = &lruvec->lrugen;
	if (!READ_ONCE(lrugen->enabled))
		return NULL;

	refs = lru_gen_page_refs(page);
	tier = lru_tier_from_refs(refs);
	min_seq = READ_ONCE(lrugen->min_seq[type]);
	hist = lru_hist_from_seq(min_seq);

	atomic_long_add(hpage_nr_pages(page),
			&lrugen->evicted[hist][type][tier]);

	return lru_gen_pack_shadow(min_seq, tier, memcgid, zone);
}

static void lru_gen_refault(struct page *page, void *shadow)
{
	struct zone *zone;
	struct mem_cgroup *memcg = NULL;
	struct lruvec *lruvec;
	struct lru_gen_struct *lrugen;
	unsigned short memcgid;
	unsigned long token_seq, min_seq, delta;
	int tier, hist;
	int type = page_is_file_cache(page);

	if (!lru_gen_unpack_shadow(shadow, &zone, &memcgid, &tier, &token_seq))
		return;

	inc_zone_state(zone, WORKINGSET_REFAULT);

	rcu_read_lock();
#ifdef CONFIG_MEMCG
	if (!mem_cgroup_disabled()) {
		memcg = mem_cgroup_from_id(memcgid);
		if (!memcg || !memcg->nodeinfo[zone_to_nid(zone)])
			goto unlock;
	}
#endif

	lruvec = mem_cgroup_zone_lruvec(zone, memcg);
	lrugen = &lruvec->lrugen;
	if (!READ_ONCE(lrugen->enabled))
		goto unlock;

	min_seq = READ_ONCE(lrugen->min_seq[type]);
	delta = (min_seq - token_seq) & LRU_GEN_SHADOW_SEQ_MASK;
	if (delta >= MIN_NR_GENS)
		goto unlock;

	hist = lru_hist_from_seq(min_seq);
	atomic_long_add(hpage_nr_pages(page),
			&lrugen->refaulted[hist][type][tier]);
	SetPageWorkingset(page);
	inc_zone_state(zone, WORKINGSET_ACTIVATE);
unlock:
	rcu_read_unlock();
}
#else /* !CONFIG_LRU_GEN */
#define SHADOW_TAG_SHIFT	0

static inline void *lru_gen_eviction(struct page *page)
{
	return NULL;
}

static inline void lru_gen_refault(struct page *page, void *shadow)
{
}
#endif /* CONFIG_LRU_GEN */

static void *pack_shadow(unsigned long eviction, struct zone *zone)
{
	eviction = (eviction << NODES_SHIFT) | zone_to_nid(zone);
	eviction = (eviction << ZONES_SHIFT) | zone_idx(zone);
#ifdef CONFIG_LRU_GEN
	eviction = (eviction << SHADOW_TAG_SHIFT);
#endif
	eviction = (eviction << RADIX_TREE_EXCEPTIONAL_SHIFT);

	return (void *)(eviction | RADIX_TREE_EXCEPTIONAL_ENTRY);
}

static bool unpack_shadow(void *shadow,
			  struct zone **zone,
			  unsigned long *distance)
{
	unsigned long entry = (unsigned long)shadow;
	unsigned long eviction;
	unsigned long refault;
	unsigned long mask;
	int zid, nid;

	entry >>= RADIX_TREE_EXCEPTIONAL_SHIFT;
#ifdef CONFIG_LRU_GEN
	if (entry & 1UL)
		return false;
	entry >>= SHADOW_TAG_SHIFT;
#endif
	zid = entry & ((1UL << ZONES_SHIFT) - 1);
	entry >>= ZONES_SHIFT;
	nid = entry & ((1UL << NODES_SHIFT) - 1);
	entry >>= NODES_SHIFT;
	eviction = entry;

	*zone = NODE_DATA(nid)->node_zones + zid;

	refault = atomic_long_read(&(*zone)->inactive_age);
	mask = ~0UL >> (NODES_SHIFT + ZONES_SHIFT + SHADOW_TAG_SHIFT +
			RADIX_TREE_EXCEPTIONAL_SHIFT);
	/*
	 * The unsigned subtraction here gives an accurate distance
	 * across inactive_age overflows in most cases.
	 *
	 * There is a special case: usually, shadow entries have a
	 * short lifetime and are either refaulted or reclaimed along
	 * with the inode before they get too old.  But it is not
	 * impossible for the inactive_age to lap a shadow entry in
	 * the field, which can then can result in a false small
	 * refault distance, leading to a false activation should this
	 * old entry actually refault again.  However, earlier kernels
	 * used to deactivate unconditionally with *every* reclaim
	 * invocation for the longest time, so the occasional
	 * inappropriate activation leading to pressure on the active
	 * list is not a problem.
	 */
	*distance = (refault - eviction) & mask;
	return true;
}

/**
 * workingset_eviction - note the eviction of a page from memory
 * @mapping: address space the page was backing
 * @page: the page being evicted
 *
 * Returns a shadow entry to be stored in @mapping->page_tree in place
 * of the evicted @page so that a later refault can be detected.
 */
void *workingset_eviction(struct address_space *mapping, struct page *page)
{
	struct zone *zone = page_zone(page);
	unsigned long eviction;

	if (lru_gen_enabled()) {
		void *shadow = lru_gen_eviction(page);

		if (shadow || !page_is_file_cache(page))
			return shadow;
	} else if (!page_is_file_cache(page)) {
		return NULL;
	}

	eviction = atomic_long_inc_return(&zone->inactive_age);
	return pack_shadow(eviction, zone);
}

/**
 * workingset_refault - evaluate the refault of a previously evicted page
 * @page: the freshly allocated replacement page
 * @shadow: shadow entry of the evicted page
 *
 * Calculates and evaluates the refault distance of the previously
 * evicted page in the context of the zone it was allocated in.
 */
void workingset_refault(struct page *page, void *shadow)
{
	unsigned long refault_distance;
	struct zone *zone;

	if (lru_gen_enabled()) {
		lru_gen_refault(page, shadow);
		return;
	}

	if (!page_is_file_cache(page))
		return;

	if (!unpack_shadow(shadow, &zone, &refault_distance))
		return;

	inc_zone_state(zone, WORKINGSET_REFAULT);

	if (refault_distance <= zone_page_state(zone, NR_ACTIVE_FILE)) {
		inc_zone_state(zone, WORKINGSET_ACTIVATE);
		SetPageActive(page);
		SetPageWorkingset(page);
		workingset_activation(page);
	}
}

/**
 * workingset_activation - note a page activation
 * @page: page that is being activated
 */
void workingset_activation(struct page *page)
{
	if (lru_gen_enabled())
		return;

	atomic_long_inc(&page_zone(page)->inactive_age);
}

/*
 * Shadow entries reflect the share of the working set that does not
 * fit into memory, so their number depends on the access pattern of
 * the workload.  In most cases, they will refault or get reclaimed
 * along with the inode, but a (malicious) workload that streams
 * through files with a total size several times that of available
 * memory, while preventing the inodes from being reclaimed, can
 * create excessive amounts of shadow nodes.  To keep a lid on this,
 * track shadow nodes and reclaim them when they grow way past the
 * point where they would still be useful.
 */

struct list_lru workingset_shadow_nodes;

static unsigned long count_shadow_nodes(struct shrinker *shrinker,
					struct shrink_control *sc)
{
	unsigned long shadow_nodes;
	unsigned long max_nodes;
	unsigned long pages;

	/* list_lru lock nests inside IRQ-safe mapping->tree_lock */
	local_irq_disable();
	shadow_nodes = list_lru_shrink_count(&workingset_shadow_nodes, sc);
	local_irq_enable();

	pages = node_present_pages(sc->nid);
	/*
	 * Active cache pages are limited to 50% of memory, and shadow
	 * entries that represent a refault distance bigger than that
	 * do not have any effect.  Limit the number of shadow nodes
	 * such that shadow entries do not exceed the number of active
	 * cache pages, assuming a worst-case node population density
	 * of 1/8th on average.
	 *
	 * On 64-bit with 7 radix_tree_nodes per page and 64 slots
	 * each, this will reclaim shadow entries when they consume
	 * ~2% of available memory:
	 *
	 * PAGE_SIZE / radix_tree_nodes / node_entries / PAGE_SIZE
	 */
	max_nodes = pages >> (1 + RADIX_TREE_MAP_SHIFT - 3);

	if (shadow_nodes <= max_nodes)
		return 0;

	return shadow_nodes - max_nodes;
}

static enum lru_status shadow_lru_isolate(struct list_head *item,
					  struct list_lru_one *lru,
					  spinlock_t *lru_lock,
					  void *arg)
{
	struct address_space *mapping;
	struct radix_tree_node *node;
	unsigned int i;
	int ret;

	/*
	 * Page cache insertions and deletions synchroneously maintain
	 * the shadow node LRU under the mapping->tree_lock and the
	 * lru_lock.  Because the page cache tree is emptied before
	 * the inode can be destroyed, holding the lru_lock pins any
	 * address_space that has radix tree nodes on the LRU.
	 *
	 * We can then safely transition to the mapping->tree_lock to
	 * pin only the address_space of the particular node we want
	 * to reclaim, take the node off-LRU, and drop the lru_lock.
	 */

	node = container_of(item, struct radix_tree_node, private_list);
	mapping = node->private_data;

	/* Coming from the list, invert the lock order */
	if (!spin_trylock(&mapping->tree_lock)) {
		spin_unlock(lru_lock);
		ret = LRU_RETRY;
		goto out;
	}

	list_lru_isolate(lru, item);
	spin_unlock(lru_lock);

	/*
	 * The nodes should only contain one or more shadow entries,
	 * no pages, so we expect to be able to remove them all and
	 * delete and free the empty node afterwards.
	 */
	BUG_ON(!workingset_node_shadows(node));
	BUG_ON(workingset_node_pages(node));

	for (i = 0; i < RADIX_TREE_MAP_SIZE; i++) {
		if (node->slots[i]) {
			BUG_ON(!radix_tree_exceptional_entry(node->slots[i]));
			node->slots[i] = NULL;
			workingset_node_shadows_dec(node);
			BUG_ON(!mapping->nrshadows);
			mapping->nrshadows--;
		}
	}
	BUG_ON(workingset_node_shadows(node));
	inc_zone_state(page_zone(virt_to_page(node)), WORKINGSET_NODERECLAIM);
	if (!__radix_tree_delete_node(&mapping->page_tree, node))
		BUG();

	spin_unlock(&mapping->tree_lock);
	ret = LRU_REMOVED_RETRY;
out:
	local_irq_enable();
	cond_resched();
	local_irq_disable();
	spin_lock(lru_lock);
	return ret;
}

static unsigned long scan_shadow_nodes(struct shrinker *shrinker,
				       struct shrink_control *sc)
{
	unsigned long ret;

	/* list_lru lock nests inside IRQ-safe mapping->tree_lock */
	local_irq_disable();
	ret =  list_lru_shrink_walk(&workingset_shadow_nodes, sc,
				    shadow_lru_isolate, NULL);
	local_irq_enable();
	return ret;
}

static struct shrinker workingset_shadow_shrinker = {
	.count_objects = count_shadow_nodes,
	.scan_objects = scan_shadow_nodes,
	.seeks = DEFAULT_SEEKS,
	.flags = SHRINKER_NUMA_AWARE,
};

/*
 * Our list_lru->lock is IRQ-safe as it nests inside the IRQ-safe
 * mapping->tree_lock.
 */
static struct lock_class_key shadow_nodes_key;

static int __init workingset_init(void)
{
	int ret;

	ret = list_lru_init_key(&workingset_shadow_nodes, &shadow_nodes_key);
	if (ret)
		goto err;
	ret = register_shrinker(&workingset_shadow_shrinker);
	if (ret)
		goto err_list_lru;
	return 0;
err_list_lru:
	list_lru_destroy(&workingset_shadow_nodes);
err:
	return ret;
}
module_init(workingset_init);
