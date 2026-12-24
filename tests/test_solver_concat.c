/* Count solver calls, not Z3 internals or wall time. Each wrapper delegates
 * to the real in-tree library, including on a cache hit in Z3 itself. */
#include <z3.h>

static unsigned extracts, arguments;

static Z3_ast count_extract(Z3_context ctx, unsigned hi, unsigned lo, Z3_ast a)
{
    extracts++;
    return Z3_mk_extract(ctx, hi, lo, a);
}

static Z3_ast count_arg(Z3_context ctx, Z3_app a, unsigned i)
{
    arguments++;
    return Z3_get_app_arg(ctx, a, i);
}

#define Z3_mk_extract count_extract
#define Z3_get_app_arg count_arg
#define main solver_main
#include "../solver/main.c"
#undef main
#undef Z3_get_app_arg
#undef Z3_mk_extract

static Z3_ast mismatch;

static void compare(Z3_ast actual, Z3_ast expected)
{
    Z3_context ctx = smt_solver.ctx;
    Z3_ast args[] = {mismatch, Z3_mk_not(ctx, Z3_mk_eq(ctx, actual, expected))};
    mismatch = Z3_mk_or(ctx, 2, args);
}

static void check_no_mismatch(void)
{
    Z3_solver solver = smt_new_solver();
    Z3_solver_assert(smt_solver.ctx, solver, mismatch);
    g_assert_cmpint(Z3_solver_check(smt_solver.ctx, solver), ==, Z3_L_FALSE);
    smt_del_solver(solver);
}

static void check_semantics(void)
{
    Z3_context ctx = smt_solver.ctx;
    mismatch = Z3_mk_false(ctx);
    /* Non-byte boundaries, shared subtrees, and a mix of literals and symbols. */
    Z3_ast piece = Z3_mk_concat(ctx, z3_new_symbol("five", 5), smt_new_const(6, 3));
    Z3_ast tree = Z3_mk_concat(ctx, Z3_mk_concat(ctx, piece, z3_new_symbol("six", 6)), piece);
    for (unsigned lo = 0; lo < SIZE(tree); lo++) {
        for (unsigned hi = lo; hi < SIZE(tree); hi++) {
            Z3_ast slice = Z3_mk_extract(ctx, hi, lo, tree);
            compare(optimize_z3_query(slice), slice);
        }
    }

    Z3_ast x = z3_new_symbol("byte", 8);
    Z3_ast end = z3_new_symbol("end", 8);
    Z3_ast zero = smt_new_const(0, 8);
    Z3_ast body = Z3_mk_concat(ctx, smt_new_const('A', 8), x);
    Z3_ast str = Z3_mk_concat(ctx, end, body);
    Z3_ast nz = Z3_mk_not(ctx, Z3_mk_eq(ctx, x, zero));
    Z3_ast terminates = Z3_mk_eq(ctx, end, zero);
    Z3_ast tests[] = {nz, terminates};
    compare(build_strlen_constraint(str, 2, 0), Z3_mk_and(ctx, 2, tests));
    compare(build_strlen_constraint(str, 2, 3), Z3_mk_and(ctx, 2, tests));
    compare(build_strlen_constraint(body, 2, 2), nz);
    compare(build_strlen_constraint(end, 0, 0), terminates);
    compare(build_strlen_constraint(Z3_mk_concat(ctx, zero, body), 2, 0), nz);

    /* A wide leaf spans two strides; the last byte is outside the prefix. */
    Z3_ast a = Z3_mk_concat(ctx, tree, z3_new_symbol("wide", 74));
    Z3_ast b = z3_new_symbol("other", 96);
    for (unsigned len = 0; len <= 12; len++) {
        Z3_ast expected = len ? Z3_mk_eq(ctx, Z3_mk_extract(ctx, 8 * len - 1, 0, a),
                                            Z3_mk_extract(ctx, 8 * len - 1, 0, b))
                              : Z3_mk_true(ctx);
        compare(build_stride_cmpeq(a, b, len), expected);
    }
    /* MEMCHR can stop early, then start a second scan at the matched byte. */
    BvReader scan = bv_reader(a, 0, 96);
    for (unsigned i = 0; i <= 9; i++) {
        compare(bv_read(&scan, 8), Z3_mk_extract(ctx, 8 * i + 7, 8 * i, a));
    }
    bv_reader_clear(&scan);
    scan = bv_reader(a, 72, 24);
    for (unsigned i = 9; i < 12; i++) {
        compare(bv_read(&scan, 8), Z3_mk_extract(ctx, 8 * i + 7, 8 * i, a));
    }
    bv_reader_clear(&scan);

    check_no_mismatch();
}

static void check_spines(unsigned len)
{
    Z3_context ctx = smt_solver.ctx;
    Z3_ast x = z3_new_symbol("x", 8), y = z3_new_symbol("y", 8);
    Z3_ast right = x, left = y;
    for (unsigned i = 1; i < len; i++) {
        right = Z3_mk_concat(ctx, y, right);
        left = Z3_mk_concat(ctx, left, x);
    }
    arguments = extracts = 0;
    Z3_ast first = Z3_mk_extract(ctx, 7, 0, right);
    Z3_ast last = Z3_mk_extract(ctx, 8 * len - 1, 8 * len - 8, left);
    g_assert_true(Z3_is_eq_ast(ctx, optimize_z3_query(first), x));
    g_assert_true(Z3_is_eq_ast(ctx, optimize_z3_query(last), y));
    g_assert_cmpuint(extracts, ==, 0);

    arguments = extracts = 0;
    Z3_ast length = build_strlen_constraint(right, len - 1, 0);
    Z3_ast equal = build_stride_cmpeq(right, left, len);
    printf("%u bytes: %u extract calls, %u argument reads\n", len, extracts, arguments);
    g_assert_cmpuint(extracts, <=, len);
    g_assert_cmpuint(arguments, <=, 64 * len);
    /* The repeated y is required both nonzero and zero. The two strings
     * have matching endpoints but differ internally unless x == y. */
    mismatch = Z3_mk_false(ctx);
    compare(length, Z3_mk_false(ctx));
    compare(equal, Z3_mk_eq(ctx, x, y));
    check_no_mismatch();
}

static void check_dependency_merges(void)
{
    Z3_context ctx = smt_solver.ctx;
    /* Join two disjoint groups and then add another constraint through one
     * old member. Every peer must see that update; the fifth byte must not. */
    const unsigned masks[] = {3, 12, 16, 6, 1};
    GHashTable *inputs = g_hash_table_new(NULL, NULL);
    collection_query_count = G_N_ELEMENTS(masks);
    for (unsigned i = 0; i < collection_query_count; i++) {
        g_hash_table_remove_all(inputs);
        for (unsigned j = 0; j < 5; j++) {
            if (masks[i] & (1u << j)) g_hash_table_add(inputs, GUINT_TO_POINTER(j));
        }
        Z3_ast x = z3_new_symbol_int(i, 8);
        z3_ast_exprs[i] = Z3_mk_eq(ctx, x, smt_new_const(i, 8));
        update_and_add_deps_to_solver(inputs, i, NULL, NULL);
    }
    mismatch = Z3_mk_false(ctx);
    Z3_ast connected[] = {z3_ast_exprs[0], z3_ast_exprs[1], z3_ast_exprs[3], z3_ast_exprs[4]};
    for (unsigned i = 0; i < 5; i++) {
        g_hash_table_remove_all(inputs);
        g_hash_table_add(inputs, GUINT_TO_POINTER(i));
        compare(get_deps(inputs), i == 4 ? z3_ast_exprs[2] : Z3_mk_and(ctx, 4, connected));
    }
    for (unsigned i = 0; i < 4; i++) g_hash_table_add(inputs, GUINT_TO_POINTER(i));
    compare(get_deps(inputs), Z3_mk_and(ctx, 5, z3_ast_exprs));
    check_no_mismatch();
    Z3_solver solver = smt_new_solver();
    add_deps_to_solver(inputs, solver, 3);
    Z3_ast_vector assertions = Z3_solver_get_assertions(ctx, solver);
    g_assert_cmpuint(Z3_ast_vector_size(ctx, assertions), ==, 4);
    Z3_solver_assert(ctx, solver, Z3_mk_not(ctx, z3_ast_exprs[3]));
    g_assert_cmpint(Z3_solver_check(ctx, solver), ==, Z3_L_TRUE);
    smt_del_solver(solver);
    g_hash_table_destroy(inputs);
}

int main(void)
{
    smt_init();
    const uint64_t wide = UINT64_C(0x1234567887654321);
    Z3_ast literal = smt_new_const(wide, 64);
    uint32_t depth;
    g_assert_cmpuint(conc_query_eval_value(smt_solver.ctx, literal, NULL, NULL, 0, NULL), ==, wide);
    g_assert_cmpuint(conc_query_eval_value(smt_solver.ctx, literal, NULL, NULL, 0, &depth), ==, wide);
    check_dependency_merges();
    check_semantics();
    check_spines(257);
    check_spines(32768);
    smt_destroy();
    return 0;
}
