/* Allocation-free, byte-exact freed ranges. Include after the runtime's integer
 * types. The caller serializes every operation, including queries. */
#ifndef BINRADAR_BR_LIFETIME_H
#define BINRADAR_BR_LIFETIME_H

#ifndef GPE_LIFETIME_CAPACITY
#define GPE_LIFETIME_CAPACITY 65536u
#endif
#if GPE_LIFETIME_CAPACITY < 1 || GPE_LIFETIME_CAPACITY > 4294967294u
#error "GPE_LIFETIME_CAPACITY must fit a nonzero 32-bit node index"
#endif

/* Inclusive endpoints also represent the final byte of the address space.
 * The AVL tree contains only nonempty, disjoint, nonadjacent ranges. Links are
 * indices, not pointers, so static storage needs no dynamic relocations.
 * Lookup is O(log n); an update touching k ranges is O((k + 1) log n).
 * Unused slots are acquired lazily; retired slots form an intrusive free list. */
struct gpe_lifetime_node {
	uint64_t first, last;
	uint32_t left, right;
	uint8_t height;
};
static struct gpe_lifetime_node gpe_lifetime_nodes[GPE_LIFETIME_CAPACITY + 1u];
static uint32_t gpe_lifetime_root, gpe_lifetime_used, gpe_lifetime_free;
static int gpe_lifetime_unavailable;

static void gpe_lifetime_lost(void)
{
	gpe_lifetime_unavailable = 1;
}

static void gpe_lifetime_height(uint32_t index)
{
	struct gpe_lifetime_node *node = &gpe_lifetime_nodes[index];
	unsigned left = gpe_lifetime_nodes[node->left].height;
	unsigned right = gpe_lifetime_nodes[node->right].height;
	node->height = 1u + (left > right ? left : right);
}

static uint32_t gpe_lifetime_rotate_left(uint32_t index)
{
	uint32_t right = gpe_lifetime_nodes[index].right;
	gpe_lifetime_nodes[index].right = gpe_lifetime_nodes[right].left;
	gpe_lifetime_nodes[right].left = index;
	gpe_lifetime_height(index);
	gpe_lifetime_height(right);
	return right;
}

static uint32_t gpe_lifetime_rotate_right(uint32_t index)
{
	uint32_t left = gpe_lifetime_nodes[index].left;
	gpe_lifetime_nodes[index].left = gpe_lifetime_nodes[left].right;
	gpe_lifetime_nodes[left].right = index;
	gpe_lifetime_height(index);
	gpe_lifetime_height(left);
	return left;
}

static uint32_t gpe_lifetime_balance(uint32_t index)
{
	struct gpe_lifetime_node *node = &gpe_lifetime_nodes[index];
	uint32_t left = node->left, right = node->right;
	int delta = (int)gpe_lifetime_nodes[left].height
		- (int)gpe_lifetime_nodes[right].height;
	if (delta > 1) {
		if (gpe_lifetime_nodes[gpe_lifetime_nodes[left].left].height
		    < gpe_lifetime_nodes[gpe_lifetime_nodes[left].right].height)
			node->left = gpe_lifetime_rotate_left(left);
		return gpe_lifetime_rotate_right(index);
	}
	if (delta < -1) {
		if (gpe_lifetime_nodes[gpe_lifetime_nodes[right].right].height
		    < gpe_lifetime_nodes[gpe_lifetime_nodes[right].left].height)
			node->right = gpe_lifetime_rotate_right(right);
		return gpe_lifetime_rotate_left(index);
	}
	gpe_lifetime_height(index);
	return index;
}

static uint32_t gpe_lifetime_acquire(uint64_t first, uint64_t last)
{
	uint32_t index = gpe_lifetime_free;
	if (index)
		gpe_lifetime_free = gpe_lifetime_nodes[index].left;
	else {
		if (gpe_lifetime_used == GPE_LIFETIME_CAPACITY) {
			gpe_lifetime_lost();
			return 0;
		}
		index = ++gpe_lifetime_used;
	}
	struct gpe_lifetime_node *node = &gpe_lifetime_nodes[index];
	node->first = first;
	node->last = last;
	node->left = node->right = 0;
	node->height = 1;
	return index;
}

static uint32_t gpe_lifetime_insert(uint32_t root, uint32_t index)
{
	if (!root) return index;
	if (gpe_lifetime_nodes[index].first < gpe_lifetime_nodes[root].first)
		gpe_lifetime_nodes[root].left =
			gpe_lifetime_insert(gpe_lifetime_nodes[root].left, index);
	else
		gpe_lifetime_nodes[root].right =
			gpe_lifetime_insert(gpe_lifetime_nodes[root].right, index);
	return gpe_lifetime_balance(root);
}

static uint32_t gpe_lifetime_erase(uint32_t root, uint64_t first)
{
	struct gpe_lifetime_node *node = &gpe_lifetime_nodes[root];
	if (first < node->first)
		node->left = gpe_lifetime_erase(node->left, first);
	else if (first > node->first)
		node->right = gpe_lifetime_erase(node->right, first);
	else {
		if (!node->left || !node->right) {
			uint32_t child = node->left ? node->left : node->right;
			node->left = gpe_lifetime_free;
			gpe_lifetime_free = root;
			return child;
		}
		uint32_t next = node->right;
		while (gpe_lifetime_nodes[next].left)
			next = gpe_lifetime_nodes[next].left;
		node->first = gpe_lifetime_nodes[next].first;
		node->last = gpe_lifetime_nodes[next].last;
		node->right = gpe_lifetime_erase(node->right, node->first);
	}
	return gpe_lifetime_balance(root);
}

/* Disjointness makes last endpoints ordered too. Find the first range whose
 * last byte is at least address, without a linear walk or an interval summary. */
static uint32_t gpe_lifetime_find(uint64_t address)
{
	uint32_t root = gpe_lifetime_root, found = 0;
	while (root) {
		if (gpe_lifetime_nodes[root].last >= address) {
			found = root;
			root = gpe_lifetime_nodes[root].left;
		} else
			root = gpe_lifetime_nodes[root].right;
	}
	return found;
}

/* Zero length is always successful. All nonempty updates after loss fail;
 * neither successful-looking clears nor later capacity relief restore history. */
static int gpe_mark_freed(uint64_t base, uint64_t length)
{
	if (!length) return 0;
	if (length - 1 > UINT64_MAX - base) gpe_lifetime_lost();
	if (gpe_lifetime_unavailable) return -1;
	uint64_t last = base + (length - 1);
	uint32_t index = gpe_lifetime_find(base ? base - 1 : 0);
	if (index && gpe_lifetime_nodes[index].first <= base
	    && gpe_lifetime_nodes[index].last >= last)
		return 0;
	while (index && (gpe_lifetime_nodes[index].first <= last
	                || (last != UINT64_MAX
	                    && gpe_lifetime_nodes[index].first == last + 1))) {
		uint64_t first = gpe_lifetime_nodes[index].first;
		if (first < base) base = first;
		if (gpe_lifetime_nodes[index].last > last)
			last = gpe_lifetime_nodes[index].last;
		gpe_lifetime_root = gpe_lifetime_erase(gpe_lifetime_root, first);
		index = gpe_lifetime_find(base ? base - 1 : 0);
	}
	index = gpe_lifetime_acquire(base, last);
	if (!index) return -1;
	gpe_lifetime_root = gpe_lifetime_insert(gpe_lifetime_root, index);
	return 0;
}

static int gpe_clear_freed(uint64_t base, uint64_t length)
{
	if (!length) return 0;
	if (length - 1 > UINT64_MAX - base) gpe_lifetime_lost();
	if (gpe_lifetime_unavailable) return -1;
	uint64_t last = base + (length - 1);
	uint32_t index = gpe_lifetime_find(base);
	while (index && gpe_lifetime_nodes[index].first <= last) {
		struct gpe_lifetime_node *node = &gpe_lifetime_nodes[index];
		if (node->first < base) {
			if (node->last > last) {
				/* Reserve the second fragment before changing the first. */
				uint32_t right = gpe_lifetime_acquire(last + 1, node->last);
				if (!right) return -1;
				node->last = base - 1;
				gpe_lifetime_root = gpe_lifetime_insert(gpe_lifetime_root, right);
				return 0;
			}
			node->last = base - 1;
		} else if (node->last > last) {
			/* The new key stays inside this range's old bounds, so its
			 * ordering relative to every other node is unchanged. */
			node->first = last + 1;
			return 0;
		} else
			gpe_lifetime_root = gpe_lifetime_erase(gpe_lifetime_root, node->first);
		index = gpe_lifetime_find(base);
	}
	return 0;
}

/* 0 clear, 1 freed overlap, 2 address overflow, 3 unavailable provider.
 * Overflow is a property of this query, not a loss of lifetime history. */
static int gpe_query_freed(uint64_t base, uint64_t length)
{
	if (!length) return 0;
	if (length - 1 > UINT64_MAX - base) return 2;
	if (gpe_lifetime_unavailable) return 3;
	uint32_t index = gpe_lifetime_find(base);
	return index && gpe_lifetime_nodes[index].first <= base + (length - 1);
}

#endif
