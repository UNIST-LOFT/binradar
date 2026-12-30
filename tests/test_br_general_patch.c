/* Run real E9 plugin code on controlled storage, including captured-only replay. */
#define TAOSC_DEST 0x1120
#define GPE_FREE_ALIGNMENT 16
#define GPE_QUARANTINE_BYTES 64
#define GPE_QUARANTINE_SLOTS 2
#include "../resources/patches/br_general_patch.c"

#define CHECK(test) do { if (!(test)) { \
	fprintf(stderr, "GPE check failed at line %d: %s\n", __LINE__, #test); return 1; \
} } while (0)

static uint8_t arena[4096] __attribute__((aligned(4096)));
static uint64_t frame_pc = 0x404040, words[2];
static struct STATE state;
static struct gpe_memory mem[2];
static struct gpe_record saved;

static void entry(unsigned kind, uint64_t a, uint64_t b)
{
	cwe805_alloc_entry(0x400000 + kind, kind, a, b, (uintptr_t)&frame_pc);
}

static void leave(uint64_t result)
{
	cwe805_alloc_leave(0, frame_pc, result, (uintptr_t)&frame_pc + 8);
}

static void allocate(uint64_t base, uint64_t size)
{
	entry(0, size, 0);
	leave(base);
}

static struct gpe_hit hit(void)
{
	return (struct gpe_hit){.state=&state, .mem=mem, .frame=&saved.frame};
}

static int live(void)
{
	struct gpe_hit h = hit();
	return gpe_evaluate(&gpe_selected, &h);
}

static int capture(void)
{
	struct gpe_hit h = hit();
	if (gpe_collect(&h, &saved)) return -1;
	saved.id = 1;
	saved.branch = gpe_evaluate(&gpe_selected, &h);
	return saved.branch;
}

static int replay(void)
{
	return gpe_replay(&gpe_selected, &gpe_binding, &saved, saved.bytes);
}

static int check_lifetimes(void)
{
	const uint64_t p = state.rdi, q = state.rsi, moved = p + 512;
	CHECK(live() == GP_CONTINUE);
	entry(3, 0, 0);
	CHECK(live() == GP_CONTINUE);
	entry(2, p, 48);
	CHECK(live() == GP_UNAVAILABLE);
	leave(0); /* Failed growth retains the old object. */
	CHECK(live() == GP_CONTINUE);
	entry(2, p, 17); leave(p);
	CHECK(gpe_query_freed(p + 17, 1) == 0); /* Not a free. */
	entry(2, p, 64); leave(moved);
	CHECK(live() == GP_REPAIR);
	CHECK(gpe_query_freed(p + 31, 1) == 1 && gpe_query_freed(p + 32, 1) == 0);
	CHECK(gpe_query_freed(moved, 64) == 0);
	CHECK(capture() == GP_REPAIR && replay() == GP_REPAIR);
	CHECK(saved.count && (saved.frame.life[0] & 3) == 1);
	allocate(p, 32);
	CHECK(live() == GP_CONTINUE && replay() == GP_REPAIR);
	CHECK(gpe_hex("475045011804050403") == 0); /* frozen (rdi, rdx) */
	CHECK(live() == GP_CONTINUE && replay() == GP_REPAIR);
	CHECK(gpe_hex("475045011804040403") == 0); /* frozen (rsi, rdx) */
	CHECK(replay() == GP_CONTINUE);
	entry(2, q, 0); leave(0);
	CHECK(live() == GP_REPAIR && replay() == GP_CONTINUE);
	CHECK(gpe_replay(&gpe_selected, &gpe_binding, &saved, saved.bytes - 1) == GP_UNAVAILABLE);
	struct gpe_binding wrong = gpe_binding;
	wrong.plan[0] ^= 1;
	CHECK(gpe_replay(&gpe_selected, &wrong, &saved, saved.bytes) == GP_UNAVAILABLE);
	uint32_t index = saved.slots[0].index;
	saved.slots[0].index = 256;
	CHECK(replay() == GP_UNAVAILABLE);
	saved.slots[0].index = index;
	saved.frame.life[0] |= 3;
	CHECK(replay() == GP_UNAVAILABLE); /* Missing even an unvisited fact. */
	gpe_release(p + 1, 6);
	gpe_replace(p + 2, 4);
	CHECK(gpe_query_freed(p, 2) == 1 && gpe_query_freed(p + 2, 4) == 0);
	CHECK(gpe_query_freed(p + 5, 2) == 1);
	gpe_replace(p, 32);
	return 0;
}

static int check_quarantine(void)
{
	uint64_t base = (uintptr_t)arena + 1024;
	for (unsigned i = 0; i < 3; ++i) {
		uint64_t arg = base + i * 64;
		allocate(arg, 32);
		gpe_quarantine(&arg);
		CHECK(arg == (i < 2 ? 0 : base));
		CHECK(gpe_query_freed(base + i * 64, 32) == 1);
	}
	/* Physical eviction does not clear the logical free. */
	CHECK(gpe_query_freed(base, 1) == 1);
	uint64_t huge = base + 256;
	allocate(huge, 64);
	gpe_quarantine(&huge);
	CHECK(huge == base + 256 && gpe_query_freed(huge, 64) == 1);
	return 0;
}

static int check_permissions(void)
{
	void *mapping = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mapping != MAP_FAILED);
	uint64_t end = (uintptr_t)mapping + 4096;
	struct gpe_memory m = {end - 2, 4, 3};
	CHECK(gpe_denied(m) == 0);
	CHECK(mprotect((void *)end, 4096, PROT_READ) == 0);
	CHECK(gpe_denied(m) == 1);
	m.access = 1;
	CHECK(gpe_denied(m) == 0); /* Two adjacent readable mappings. */
	CHECK(mprotect((void *)end, 4096, PROT_WRITE) == 0);
	CHECK(gpe_denied(m) == 1);
	m.access = 2;
	CHECK(gpe_denied(m) == 0);
	CHECK(mprotect((void *)end, 4096, PROT_NONE) == 0);
	CHECK(gpe_denied(m) == 1);
	m.size = 2;
	CHECK(gpe_denied(m) == 0);
	CHECK(munmap(mapping, 8192) == 0);
	CHECK(gpe_denied(m) == 1);
	m.size = 0;
	CHECK(gpe_denied(m) == 0);
	m = (struct gpe_memory){UINT64_MAX, 2, 0};
	CHECK(gpe_denied(m) == 0);
	m.access = 1;
	CHECK(gpe_denied(m) == 1);
	return 0;
}

static int check_order(void)
{
	struct clamp slots[256] = {{0}};
	struct gpe_hit h = hit();
	h.clamps = slots;
	/* any(c, fits(c,rdi,1) || checked_mul(rcx,4) == 0) */
	CHECK(gpe_hex("4750450138270f040502012034040202040200") == 0);
	slots[255] = (struct clamp){state.rdi, state.rdi + 4};
	CHECK(gpe_evaluate(&gpe_selected, &h) == GP_REPAIR);
	slots[254] = slots[255];
	slots[255] = (struct clamp){0};
	CHECK(gpe_evaluate(&gpe_selected, &h) == GP_TRAP);
	/* Two distinct witnesses do not satisfy the same-clamp conjunction. */
	CHECK(gpe_hex("4750450139260f04050201230f040402010401") != 0); /* bool ordering */
	CHECK(gpe_hex("4750450139260f040502010f04040201") == 0);
	h = hit(); h.clamps = slots;
	slots[253] = (struct clamp){state.rsi, state.rsi + 4};
	CHECK(gpe_evaluate(&gpe_selected, &h) == GP_REPAIR);
	slots[253].end = state.rdi + 4;
	CHECK(gpe_evaluate(&gpe_selected, &h) == GP_CONTINUE);
	return 0;
}

static int check_selector(void)
{
	static struct { uint32_t id, iteration, length, capacity; uint8_t bytes[16]; } wire;
	wire.id = 1; wire.length = 5; wire.capacity = 16;
	memcpy(wire.bytes, "GPE\1\1", 5);
	gpe_selector = (const struct gpe_selector *)&wire;
	gpe_capacity = 16;
	CHECK(!gpe_select());
	wire.iteration = 1;
	CHECK(gpe_select() && live() == GP_REPAIR);
	CHECK(gpe_dispatch(&state, mem, 2) == (void *)(uintptr_t)(state.rip - BROBS_PATCH_LOCATION + TAOSC_DEST));
	wire.iteration = 2; wire.id = 0; wire.bytes[4] = 0;
	CHECK(!gpe_dispatch(&state, mem, 2));
	wire.iteration = 3; wire.id = 1; wire.length = 6;
	wire.bytes[4] = GP_NOT; wire.bytes[5] = GP_FALSE;
	CHECK(gpe_select() && live() == GP_REPAIR);
	gpe_selector = NULL;
	return 0;
}

int main(int argc, char **argv, char **envp)
{
	init(argc, (const char *const *)argv, envp);
	arena[0] = 7;
	arena[256] = 23;
	words[1] = UINT64_C(0x123456789abcdef0);
	state = (struct STATE){.rax=0x80ff, .rbx=-8, .rcx=-1, .rdx=16,
		.rdi=(uintptr_t)arena + 256, .rsi=(uintptr_t)arena + 128,
		.rip=(uintptr_t)arena + BROBS_PATCH_LOCATION, .rsp=(uintptr_t)words};
	mem[0] = (struct gpe_memory){state.rdi, 1, 1};
	mem[1] = (struct gpe_memory){state.rsi + 31, 2, 3};
	allocate(state.rdi, 32);
	allocate(state.rsi, 32);
	if (argc > 1) {
		for (int i = 1; i < argc; ++i) {
			if (gpe_hex(argv[i])) { printf("invalid\n"); continue; }
			int branch = live();
			CHECK(capture() == branch && replay() == branch);
			printf("%d\n", branch);
		}
		return 0;
	}
	CHECK(check_lifetimes() == 0);
	CHECK(check_quarantine() == 0);
	CHECK(check_permissions() == 0);
	CHECK(check_order() == 0);
	CHECK(check_selector() == 0);
	gpe_lost();
	CHECK(gpe_hex("4750450126001700") == 0 && live() == GP_CONTINUE);
	CHECK(gpe_hex("475045011700") == 0 && live() == GP_UNAVAILABLE);
	mem[0].size = 0;
	CHECK(live() == GP_CONTINUE);
	mem[0] = (struct gpe_memory){UINT64_MAX, 2, 2};
	CHECK(live() == GP_TRAP);
	return 0;
}
