#include "sbsv.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int assert_no_error(int condition, const char *message) {
    if (condition) {
        fprintf(stderr, "Assertion failed: %s\n", message);
        exit(1);
    }
    return 0;
}

static int assert_true(int condition, const char* message) {
    if (!condition) {
        fprintf(stderr, "Assertion failed: %s\n", message);
        return 1;
    }
    return 0;
}

static int assert_str_eq(const char* actual, const char* expected, const char* message) {
    if ((actual == NULL && expected != NULL) || (actual != NULL && expected == NULL)) {
        fprintf(stderr, "Assertion failed: %s (null mismatch)\n", message);
        return 1;
    }

    if (actual != NULL && strcmp(actual, expected) != 0) {
        fprintf(stderr, "Assertion failed: %s\nExpected: %s\nActual  : %s\n", message, expected, actual);
        return 1;
    }

    return 0;
}

static int assert_contains(const char* haystack, const char* needle, const char* message) {
    if (haystack == NULL || needle == NULL || strstr(haystack, needle) == NULL) {
        fprintf(stderr, "Assertion failed: %s\n", message);
        return 1;
    }
    return 0;
}

static int test_escape_roundtrip(void) {
    const char* source = "should escape ]]\\ this";
    char* escaped = NULL;
    char* unescaped = NULL;
    sbsv_status status;
    int failed = 0;

    status = sbsv_escape_str(source, &escaped);
    failed |= assert_true(status == SBSV_OK, "escape should succeed");

    if (!failed) {
        status = sbsv_unescape_str(escaped, &unescaped);
        failed |= assert_true(status == SBSV_OK, "unescape should succeed");
    }

    if (!failed) {
        failed |= assert_str_eq(unescaped, source, "roundtrip should preserve source");
    }

    sbsv_free_string(escaped);
    sbsv_free_string(unescaped);
    return failed;
}

static int test_escape_examples(void) {
    char* escaped = NULL;
    char* unescaped = NULL;
    int failed = 0;

    failed |= assert_true(sbsv_escape_str("this is a test]", &escaped) == SBSV_OK, "escape literal should succeed");
    if (!failed) {
        failed |= assert_str_eq(escaped, "this is a test\\]", "escape ] should match python behavior");
    }
    sbsv_free_string(escaped);
    escaped = NULL;

    failed |= assert_true(sbsv_unescape_str(",|\\]\\][[]]", &unescaped) == SBSV_OK, "unescape literal should succeed");
    if (!failed) {
        failed |= assert_str_eq(unescaped, ",|]][[]]", "unescape sequence should match python behavior");
    }
    sbsv_free_string(unescaped);

    return failed;
}

static int test_tokenize_escape(void) {
    sbsv_token_list tokens;
    int failed = 0;

    memset(&tokens, 0, sizeof(tokens));
    failed |= assert_true(
        sbsv_tokenize_line("[mem] [pos] [seed 123] [id should escape \\]\\]\\ this] [file /path/to/file\\\"]", &tokens) == SBSV_OK,
        "tokenize should succeed"
    );

    if (!failed) {
        failed |= assert_true(tokens.count == 5, "token count should be 5");
    }
    if (!failed) {
        failed |= assert_str_eq(tokens.items[0], "mem", "token 0");
        failed |= assert_str_eq(tokens.items[1], "pos", "token 1");
        failed |= assert_str_eq(tokens.items[2], "seed 123", "token 2");
        failed |= assert_str_eq(tokens.items[3], "id should escape \\]\\]\\ this", "token 3");
        failed |= assert_str_eq(tokens.items[4], "file /path/to/file\\\"", "token 4");
    }

    sbsv_free_token_list(&tokens);
    return failed;
}

static int test_long_token_delimiters(void) {
    sbsv_token_list tokens;
    const char* text = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz";
    char line[512];
    char expected[128];
    int failed = 0;
    snprintf(line, sizeof(line), "[ %s ] [v %s\\]x] [v \"%s]\"] [v %s[a]]", text, text, text, text);
    failed |= assert_true(sbsv_tokenize_line_strict(line, &tokens) == SBSV_OK,
        "plain, escaped, quoted and nested long tokens");
    failed |= assert_true(tokens.count == 4, "all long fields retained");
    if (!failed) {
        failed |= assert_str_eq(tokens.items[0], text, "trim long token");
        snprintf(expected, sizeof(expected), "v %s\\]x", text);
        failed |= assert_str_eq(tokens.items[1], expected, "escaped closing bracket");
        snprintf(expected, sizeof(expected), "v \"%s]\"", text);
        failed |= assert_str_eq(tokens.items[2], expected, "quoted closing bracket");
        snprintf(expected, sizeof(expected), "v %s[a]", text);
        failed |= assert_str_eq(tokens.items[3], expected, "nested closing bracket");
    }
    sbsv_free_token_list(&tokens);
    return failed;
}

static int test_tokenize_remove_noise(void) {
    sbsv_token_list tokens;
    int failed = 0;

    memset(&tokens, 0, sizeof(tokens));
    failed |= assert_true(
        sbsv_tokenize_line("[mem] [neg] id is [id myid] and file is [file myfile!]", &tokens) == SBSV_OK,
        "tokenize with noise should succeed"
    );

    if (!failed) {
        failed |= assert_true(tokens.count == 4, "token count should be 4");
        failed |= assert_str_eq(tokens.items[0], "mem", "token 0");
        failed |= assert_str_eq(tokens.items[1], "neg", "token 1");
        failed |= assert_str_eq(tokens.items[2], "id myid", "token 2");
        failed |= assert_str_eq(tokens.items[3], "file myfile!", "token 3");
    }

    sbsv_free_token_list(&tokens);
    return failed;
}

static sbsv_status custom_hex(const char* input, sbsv_value* out_value, void* user_data) {
    char* end_ptr;
    (void)user_data;
    out_value->type = SBSV_VALUE_INT;
    out_value->data.int_value = strtoll(input, &end_ptr, 16);
    if (*end_ptr != '\0') {
        return SBSV_ERR_INVALID_ARG;
    }
    return SBSV_OK;
}

typedef struct {
    long long parsed;
} custom_boxed_int;

static int g_custom_boxed_int_freed = 0;

static void custom_boxed_int_free(void* ptr) {
    if (ptr != NULL) {
        g_custom_boxed_int_freed += 1;
        free(ptr);
    }
}

static sbsv_status custom_boxed_int_parse(const char* input, sbsv_value* out_value, void* user_data) {
    custom_boxed_int* boxed;
    char* end_ptr;
    (void)user_data;

    boxed = (custom_boxed_int*)malloc(sizeof(custom_boxed_int));
    if (boxed == NULL) {
        return SBSV_ERR_ALLOC;
    }

    boxed->parsed = strtoll(input, &end_ptr, 10);
    if (*end_ptr != '\0') {
        free(boxed);
        return SBSV_ERR_INVALID_ARG;
    }

    return sbsv_value_set_custom_ptr(out_value, boxed, custom_boxed_int_free);
}

static int test_parser_basic(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row* row;
    const sbsv_value* value;

    failed |= assert_true(parser != NULL, "parser should be created");
    if (failed) {
        return failed;
    }

    failed |= assert_true(sbsv_parser_add_schema(parser, "[node] [id: int] [value: int]") == SBSV_OK, "add node schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[edge] [src: int] [dst: int] [value: int]") == SBSV_OK, "add edge schema");

    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[node] [id 1] [value 2]\n"
            "[node] [id 2] [value 3]\n"
            "[edge] [src 1] [dst 2] [value 6]\n"
            "2026-09-15 12:00:00 - [node] [id 3] [value 4]\n"
        ) == SBSV_OK,
        "parse basic content"
    );

    if (!failed) {
        failed |= assert_true(sbsv_parser_row_count(parser) == 4, "row count should include text-prefixed SBSV");
    }

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        failed |= assert_true(row != NULL, "row 0 exists");
        if (row != NULL) {
            value = sbsv_row_get(row, "id");
            failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 1, "node.id should be int 1");
            value = sbsv_row_get(row, "value");
            failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 2, "node.value should be int 2");
        }
    }

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_nullable_and_list(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row* row;
    const sbsv_value* file_value;
    const sbsv_value* vals;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[mem] [neg] [id: str] [file?: str]") == SBSV_OK, "add nullable schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [vals: list[int]]") == SBSV_OK, "add list schema");
    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[mem] [neg] [id x] [file]\n"
            "[data] [vals [1] [2] [3]]\n"
        ) == SBSV_OK,
        "parse nullable and list"
    );

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        file_value = sbsv_row_get(row, "file");
        failed |= assert_true(file_value != NULL && file_value->type == SBSV_VALUE_NULL, "nullable empty value should become null");
    }

    if (!failed) {
        row = sbsv_parser_row_at(parser, 1);
        vals = sbsv_row_get(row, "vals");
        failed |= assert_true(vals != NULL && vals->type == SBSV_VALUE_LIST && vals->data.list.count == 3, "list should have 3 values");
        if (vals != NULL && vals->type == SBSV_VALUE_LIST && vals->data.list.count == 3) {
            failed |= assert_true(vals->data.list.items[0].data.int_value == 1, "list item 0");
            failed |= assert_true(vals->data.list.items[1].data.int_value == 2, "list item 1");
            failed |= assert_true(vals->data.list.items[2].data.int_value == 3, "list item 2");
        }
    }

    sbsv_parser_free(parser);
    return failed;
}

static int test_empty_list_values(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    size_t i;
    failed |= assert_true(sbsv_parser_add_schema(parser,
        "[def] [pc: int] [dst: int] [src?: list[int]]") == SBSV_OK, "add list schema");
    failed |= assert_true(sbsv_parser_loads(parser,
        "[def] [pc 1] [dst 3] [src []]\n"
        "[def] [pc 2] [dst 3] [src \"\"]\n"
        "[def] [pc 3] [dst 3] [src [ ] []]\n"
        "[def] [pc 4] [dst 3] [src [] [7] [] [9]]\n"
        "[def] [pc 5] [dst 3] [src]") == SBSV_OK, "parse empty and nullable lists");
    failed |= assert_true(sbsv_parser_row_count(parser) == 5, "retain every list row");
    if (!failed) {
        const sbsv_value_list* list;
        const sbsv_value* missing;
        for (i = 0; i < 3; ++i) {
            list = sbsv_row_get_list(sbsv_parser_row_at(parser, i), "src");
            failed |= assert_true(list != NULL && list->count == 0, "empty list, not null");
        }
        list = sbsv_row_get_list(sbsv_parser_row_at(parser, 3), "src");
        failed |= assert_true(list != NULL && list->count == 2
            && list->items[0].data.int_value == 7 && list->items[1].data.int_value == 9,
            "skip empty tokens without changing item order");
        missing = sbsv_row_get(sbsv_parser_row_at(parser, 4), "src");
        failed |= assert_true(missing != NULL && missing->type == SBSV_VALUE_NULL,
            "nullable field without a value stays null");
    }
    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_custom_type_and_registration_order(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row* row;
    const sbsv_value* value;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_custom_type(parser, "hex2", custom_hex, NULL) == SBSV_OK, "register custom type before schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[d] [v: hex2]") == SBSV_OK, "add custom schema");
    failed |= assert_true(sbsv_parser_loads(parser, "[d] [v 1a]\n") == SBSV_OK, "parse custom type data");

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        value = sbsv_row_get(row, "v");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 26, "hex custom type should parse to 26");
    }

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_builtin_hex(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    const sbsv_row* row;
    const sbsv_value* wide;
    int failed = 0;
    int valid = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(
        sbsv_parser_add_schema(parser, "[d] [small: hex] [wide: hex]") == SBSV_OK,
        "add built-in hex schema"
    );
    failed |= assert_true(
        sbsv_parser_loads(parser, "[d] [small ff] [wide ffffffffffffffff]\n") == SBSV_OK,
        "parse built-in hex values"
    );
    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        failed |= assert_true(
            sbsv_row_get_int(row, "small", &valid) == 255 && valid,
            "small hex should use signed storage"
        );
        wide = sbsv_row_get(row, "wide");
        failed |= assert_true(
            wide != NULL && wide->type == SBSV_VALUE_UINT
                && sbsv_row_get_uint(row, "wide", &valid) == 0xffffffffffffffffULL
                && valid,
            "wide hex should use unsigned storage"
        );
    }

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_rejects_late_or_unknown_custom_types(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[d] [v: str]") == SBSV_OK, "add string schema");
    failed |= assert_true(sbsv_parser_add_custom_type(parser, "hex3", custom_hex, NULL) == SBSV_ERR_INVALID_ARG, "late custom type should fail");
    sbsv_parser_free(parser);

    parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    failed |= assert_true(parser != NULL, "parser should be recreated");
    failed |= assert_true(
        sbsv_parser_add_custom_type(parser, "hex", custom_hex, NULL) == SBSV_ERR_INVALID_ARG,
        "built-in type replacement should fail"
    );
    failed |= assert_true(sbsv_parser_add_schema(parser, "[d] [v: hex4]") == SBSV_ERR_INVALID_ARG, "unknown custom type should fail during schema registration");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[d] [v: list[hex4]]") == SBSV_ERR_INVALID_ARG, "unknown list subtype should fail during schema registration");
    sbsv_parser_free(parser);

    return failed;
}

static int test_parser_duplicating_names_with_tags(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row* row;
    const sbsv_value* value;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(
        sbsv_parser_add_schema(parser, "[my-schema] [node$0: int] [node$1: int] [node$2: int]") == SBSV_OK,
        "add duplicate-name schema"
    );
    failed |= assert_true(
        sbsv_parser_loads(parser, "[my-schema] [node 1] [node 2] [node 3]\n") == SBSV_OK,
        "parse duplicate-name data"
    );

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        failed |= assert_true(row != NULL, "row 0 exists");
        if (row != NULL) {
            value = sbsv_row_get(row, "node$0");
            failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 1, "node$0 should be 1");
            value = sbsv_row_get(row, "node$1");
            failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 2, "node$1 should be 2");
            value = sbsv_row_get(row, "node$2");
            failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 3, "node$2 should be 3");
        }
    }

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_name_matching_ignores_unknown_in_order(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row* row;
    const sbsv_value* node_value;
    const sbsv_value* value_value;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[my-schema] [node: int] [value: int]") == SBSV_OK, "add name matching schema");
    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[my-schema] [node 1] [unknown element] [value 3] [trailing noise]\n"
        ) == SBSV_OK,
        "parse data with unknown elements"
    );

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        failed |= assert_true(row != NULL, "row 0 exists");
        if (row != NULL) {
            node_value = sbsv_row_get(row, "node");
            value_value = sbsv_row_get(row, "value");
            failed |= assert_true(node_value != NULL && node_value->type == SBSV_VALUE_INT && node_value->data.int_value == 1, "node should be 1");
            failed |= assert_true(value_value != NULL && value_value->type == SBSV_VALUE_INT && value_value->data.int_value == 3, "value should be 3");
        }
    }

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_group_and_index(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    sbsv_index_range* ranges = NULL;
    size_t range_count = 0;
    const sbsv_row** rows = NULL;
    size_t row_count = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [begin]") == SBSV_OK, "add begin schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [end]") == SBSV_OK, "add end schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[block] [data: int]") == SBSV_OK, "add block schema");
    failed |= assert_true(sbsv_parser_add_group(parser, "data", "[data] [begin]", "[data] [end]") == SBSV_OK, "add group");
    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[data] [begin]\n"
            "[block] [data 1]\n"
            "[block] [data 2]\n"
            "[data] [end]\n"
        ) == SBSV_OK,
        "parse grouped data"
    );

    failed |= assert_true(sbsv_parser_get_group_indices(parser, "data", &ranges, &range_count) == SBSV_OK, "read group indices");
    if (!failed) {
        failed |= assert_true(range_count == 1, "one group expected");
        failed |= assert_true(ranges[0].start == 0 && ranges[0].end == 3, "group range should match");
    }

    if (!failed) {
        failed |= assert_true(sbsv_parser_get_rows_by_index(parser, "[block]", ranges[0], &rows, &row_count) == SBSV_OK, "query by index range");
        failed |= assert_true(row_count == 2, "two block rows expected");
        if (row_count == 2) {
            const sbsv_value* first = sbsv_row_get(rows[0], "data");
            const sbsv_value* second = sbsv_row_get(rows[1], "data");
            failed |= assert_true(first != NULL && first->data.int_value == 1, "first block value");
            failed |= assert_true(second != NULL && second->data.int_value == 2, "second block value");
        }
    }

    sbsv_free_row_ref_array(rows);
    sbsv_free_group_indices(ranges);
    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_group_schema_realloc_safety(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    sbsv_index_range* ranges = NULL;
    size_t range_count = 0;
    const sbsv_row** rows = NULL;
    size_t row_count = 0;
    int i;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [begin]") == SBSV_OK, "add begin schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [end]") == SBSV_OK, "add end schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[block] [data: int]") == SBSV_OK, "add block schema");
    failed |= assert_true(sbsv_parser_add_group(parser, "data", "[data] [begin]", "[data] [end]") == SBSV_OK, "add group before further schemas");

    for (i = 0; i < 64 && !failed; ++i) {
        char schema_expr[64];
        snprintf(schema_expr, sizeof(schema_expr), "[extra-%d] [v: int]", i);
        failed |= assert_true(sbsv_parser_add_schema(parser, schema_expr) == SBSV_OK, "add extra schema");
    }

    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[data] [begin]\n"
            "[block] [data 11]\n"
            "[block] [data 22]\n"
            "[data] [end]\n"
        ) == SBSV_OK,
        "parse grouped data after schema realloc"
    );

    failed |= assert_true(sbsv_parser_get_group_indices(parser, "data", &ranges, &range_count) == SBSV_OK, "read group indices");
    if (!failed) {
        failed |= assert_true(range_count == 1, "one group expected");
        failed |= assert_true(ranges[0].start == 0 && ranges[0].end == 3, "group range should match");
    }

    if (!failed) {
        failed |= assert_true(sbsv_parser_get_rows_by_index(parser, "[block]", ranges[0], &rows, &row_count) == SBSV_OK, "query by index range");
        failed |= assert_true(row_count == 2, "two block rows expected");
        if (row_count == 2) {
            const sbsv_value* first = sbsv_row_get(rows[0], "data");
            const sbsv_value* second = sbsv_row_get(rows[1], "data");
            failed |= assert_true(first != NULL && first->data.int_value == 11, "first block value");
            failed |= assert_true(second != NULL && second->data.int_value == 22, "second block value");
        }
    }

    sbsv_free_row_ref_array(rows);
    sbsv_free_group_indices(ranges);
    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_ordered_query(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const char* schemas[2] = {"node", "edge"};
    const sbsv_row** rows = NULL;
    size_t row_count = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[node] [id: int] [value: int]") == SBSV_OK, "add node schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[edge] [src: int] [dst: int] [value: int]") == SBSV_OK, "add edge schema");
    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[node] [id 1] [value 2]\n"
            "[node] [id 2] [value 3]\n"
            "[edge] [src 1] [dst 2] [value 6]\n"
            "[edge] [src 1] [dst 3] [value 10]\n"
        ) == SBSV_OK,
        "parse for ordered query"
    );

    failed |= assert_true(sbsv_parser_get_rows_in_order(parser, schemas, 2, &rows, &row_count) == SBSV_OK, "ordered filtered query");
    if (!failed) {
        failed |= assert_true(row_count == 4, "ordered query row count");
        if (row_count == 4) {
            failed |= assert_true(strcmp(sbsv_row_schema_name(rows[0]), "node") == 0, "row0 schema");
            failed |= assert_true(strcmp(sbsv_row_schema_name(rows[1]), "node") == 0, "row1 schema");
            failed |= assert_true(strcmp(sbsv_row_schema_name(rows[2]), "edge") == 0, "row2 schema");
            failed |= assert_true(strcmp(sbsv_row_schema_name(rows[3]), "edge") == 0, "row3 schema");
        }
    }

    sbsv_free_row_ref_array(rows);
    sbsv_parser_free(parser);
    return failed;
}

static int test_ordered_repeated_schemas(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    const char* selected[] = {"[g] [a]", "g$c", "empty", "g$b", "g$a"};
    const size_t ids[] = {0, 1, 1, 3, 4, 5, 5, 6};
    const sbsv_row** rows = NULL;
    size_t count, i;
    int failed = 0;

    failed |= assert_true(sbsv_parser_add_schema(parser, "[g] [a]") == SBSV_OK, "register a");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[g] [b]") == SBSV_OK, "register b");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[g] [c]") == SBSV_OK, "register c");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[empty]") == SBSV_OK, "register empty");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[other]") == SBSV_OK, "register other");
    failed |= assert_true(sbsv_parser_loads(parser,
        "[g][c]\n[g][a]\n[other]\n[g][b]\n[g][c]\n[g][a]\n[g][b]") == SBSV_OK,
        "load interleaved rows");
    failed |= assert_true(sbsv_parser_get_rows_in_order(parser, selected, 5, &rows, &count) == SBSV_OK,
        "merge interleaved repeated selections");
    failed |= assert_true(count == sizeof(ids) / sizeof(ids[0]), "repeat the selected rows");
    for (i = 0; !failed && i < count; ++i) {
        failed |= assert_true(rows[i] == sbsv_parser_row_at(parser, ids[i]), "ordered row identity");
    }
    sbsv_free_row_ref_array(rows);
    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_index_boundaries(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    const sbsv_row** rows = NULL;
    size_t count = 0;
    size_t start, end, i;
    int failed = 0;

    failed |= assert_true(parser != NULL, "create range parser");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[graph] [node] [value: int]") == SBSV_OK, "add range schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[other]") == SBSV_OK, "add other schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[empty]") == SBSV_OK, "add empty schema");
    for (i = 0; i < 40; ++i) {
        failed |= assert_true(sbsv_parser_parse_line(parser,
            i % 3 == 1 ? "[graph] [node] [value 1]" : "[other]", i + 1) == SBSV_OK,
            "append range row");
    }
    for (start = 0; start < 43; ++start) {
        for (end = 0; end < 43; ++end) {
            sbsv_index_range range = {start, end};
            size_t expected_count = 0;
            failed |= assert_true(sbsv_parser_get_rows_by_index(parser,
                "[graph] [node]", range, &rows, &count) == SBSV_OK, "query inclusive range");
            for (i = 0; i < 40; ++i) {
                if (i % 3 == 1 && i >= start && i <= end) {
                    if (expected_count < count) {
                        failed |= assert_true(rows[expected_count] == sbsv_parser_row_at(parser, i), "range row identity");
                    }
                    ++expected_count;
                }
            }
            failed |= assert_true(count == expected_count, "range row count");
            sbsv_free_row_ref_array(rows);
            rows = NULL;
        }
    }
    {
        sbsv_index_range range = {0, (size_t)-1};
        failed |= assert_true(sbsv_parser_get_rows_by_index(parser, "graph$node", range,
            &rows, &count) == SBSV_OK, "range ending at SIZE_MAX");
        failed |= assert_true(count == 13, "full range row count");
        sbsv_free_row_ref_array(rows);
        rows = NULL;
        failed |= assert_true(sbsv_parser_get_rows_by_index(parser, "empty", range,
            &rows, &count) == SBSV_OK, "empty schema range");
        failed |= assert_true(count == 0, "empty schema row count");
        sbsv_free_row_ref_array(rows);
    }
    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_get_rows_by_schema(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row** rows = NULL;
    size_t row_count = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[node] [id: int] [value: int]") == SBSV_OK, "add node schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[edge] [src: int] [dst: int] [value: int]") == SBSV_OK, "add edge schema");
    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[node] [id 1] [value 2]\n"
            "[edge] [src 1] [dst 2] [value 6]\n"
            "[node] [id 2] [value 3]\n"
        ) == SBSV_OK,
        "parse rows for schema query"
    );

    failed |= assert_true(sbsv_parser_get_rows(parser, "node", &rows, &row_count) == SBSV_OK, "query rows by schema name");
    if (!failed) {
        failed |= assert_true(row_count == 2, "node row count should be 2");
        if (row_count == 2) {
            const sbsv_value* id0 = sbsv_row_get(rows[0], "id");
            const sbsv_value* id1 = sbsv_row_get(rows[1], "id");
            failed |= assert_true(id0 != NULL && id0->data.int_value == 1, "first node id");
            failed |= assert_true(id1 != NULL && id1->data.int_value == 2, "second node id");
        }
    }
    sbsv_free_row_ref_array(rows);
    rows = NULL;

    failed |= assert_true(sbsv_parser_get_rows(parser, "[edge]", &rows, &row_count) == SBSV_OK, "query rows by schema expression");
    if (!failed) {
        failed |= assert_true(row_count == 1, "edge row count should be 1");
        if (row_count == 1) {
            const sbsv_value* val = sbsv_row_get(rows[0], "value");
            failed |= assert_true(val != NULL && val->data.int_value == 6, "edge value should be 6");
        }
    }
    sbsv_free_row_ref_array(rows);

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_unknown_schema_error_context(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_NO_IGNORE_UNKNOWN);
    int failed = 0;
    sbsv_status status;
    const char* error;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[node] [id: int]") == SBSV_OK, "add schema for unknown test");

    status = sbsv_parser_loads(parser, "[edge] [id 1]\n");
    failed |= assert_true(status == SBSV_ERR_INVALID_ARG, "unknown schema should fail when ignore_unknown=0");

    error = sbsv_parser_last_error(parser);
    failed |= assert_contains(error, "line=1", "error should contain line number");
    failed |= assert_contains(error, "schema=edge", "error should contain schema name");

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_malformed_unknown_schema_lines(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    sbsv_status status;
    const sbsv_row* row;
    const sbsv_value* value;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[known] [id: int]") == SBSV_OK, "add known schema");
    status = sbsv_parser_loads(
        parser,
        "[unknown] [broken\n"
        "[unknown] [value \"broken]\n"
        "[known] [id 1]\n"
    );
    failed |= assert_true(status == SBSV_OK, "malformed unknown schemas should be ignored");
    failed |= assert_true(sbsv_parser_row_count(parser) == 1, "only known row should be parsed");
    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        value = sbsv_row_get(row, "id");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 1, "known id should parse");
    }
    sbsv_parser_free(parser);

    parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    failed |= assert_true(parser != NULL, "parser should be recreated");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[known] [id: int]") == SBSV_OK, "add known schema again");
    status = sbsv_parser_loads(parser, "[known] [id 1\n");
    failed |= assert_true(status == SBSV_ERR_INVALID_ARG, "malformed known schema should fail");
    sbsv_parser_free(parser);

    parser = sbsv_parser_new(SBSV_PARSER_NO_IGNORE_UNKNOWN);
    failed |= assert_true(parser != NULL, "strict parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[known] [id: int]") == SBSV_OK, "add strict known schema");
    status = sbsv_parser_loads(parser, "[unknown] [broken\n");
    failed |= assert_true(status == SBSV_ERR_INVALID_ARG, "malformed unknown schema should fail when not ignoring unknown");
    sbsv_parser_free(parser);

    return failed;
}

static int test_parser_error_detail_not_corrupted(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    sbsv_status status;
    const char* error;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[pointer] [size: int] [target: int]") == SBSV_OK, "add pointer schema");

    status = sbsv_parser_loads(parser, "[pointer] [sz 8] [target 10]\n");
    failed |= assert_true(status == SBSV_ERR_INVALID_ARG, "missing key should fail");

    error = sbsv_parser_last_error(parser);
    failed |= assert_contains(error, "line=1", "error should contain line number");
    failed |= assert_contains(error, "schema=pointer", "error should contain schema name");
    failed |= assert_contains(error, "missing key", "error should keep inner parse detail");

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_load_file_from_fp(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    FILE* fp = NULL;
    int failed = 0;
    const sbsv_row* row;
    const sbsv_value* value;

    failed |= assert_true(parser != NULL, "parser should be created");
    if (failed) {
        return failed;
    }

    failed |= assert_true(sbsv_parser_add_schema(parser, "[node] [id: int] [value: int]") == SBSV_OK, "add node schema");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[edge] [src: int] [dst: int] [value: int]") == SBSV_OK, "add edge schema");

    fp = tmpfile();
    failed |= assert_true(fp != NULL, "tmpfile should be created");
    if (!failed) {
        failed |= assert_true(
            fputs(
                "[node] [id 1] [value 2]\n"
                "[edge] [src 1] [dst 2] [value 6]\n",
                fp
            ) >= 0,
            "write tmp data"
        );
    }

    if (!failed) {
        rewind(fp);
        failed |= assert_true(sbsv_parser_load_file(parser, fp) == SBSV_OK, "load from FILE* should succeed");
    }

    if (!failed) {
        failed |= assert_true(sbsv_parser_row_count(parser) == 2, "row count should be 2");
        row = sbsv_parser_row_at(parser, 1);
        failed |= assert_true(row != NULL, "row 1 exists");
        if (row != NULL) {
            value = sbsv_row_get(row, "value");
            failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 6, "edge.value should be int 6");
        }
    }

    if (fp != NULL) {
        fclose(fp);
    }
    sbsv_parser_free(parser);
    return failed;
}

static int test_long_file_and_reused_tokens(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    FILE* fp = tmpfile();
    size_t i;
    int failed = 0;
    const char* value;
    failed |= assert_true(fp != NULL, "open long line file");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[log] [message: str]") == SBSV_OK,
        "register log schema");
    if (!failed) {
        fputs("[log] [message ", fp);
        for (i = 0; i < 10000; ++i) {
            fputc('x', fp);
        }
        fputs("]\n[log] [message short]\n[log] [message \"last ]\"]", fp);
        rewind(fp);
        failed |= assert_true(sbsv_parser_load_file(parser, fp) == SBSV_OK, "read long and short lines");
        failed |= assert_true(sbsv_parser_row_count(parser) == 3, "include final line without newline");
    }
    if (!failed) {
        value = sbsv_row_get_string(sbsv_parser_row_at(parser, 0), "message");
        failed |= assert_true(value != NULL && strlen(value) == 10000 && value[9999] == 'x',
            "previous long value survives reuse");
        failed |= assert_str_eq(sbsv_row_get_string(sbsv_parser_row_at(parser, 1), "message"),
            "short", "short value");
        failed |= assert_str_eq(sbsv_row_get_string(sbsv_parser_row_at(parser, 2), "message"),
            "last ]", "quoted final value");
    }
    if (fp != NULL) {
        fclose(fp);
    }
    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_custom_void_pointer_type(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row* row;
    const sbsv_value* value;
    custom_boxed_int* boxed;

    g_custom_boxed_int_freed = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_custom_type(parser, "boxed_int", custom_boxed_int_parse, NULL) == SBSV_OK, "register boxed custom type");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[obj] [v: boxed_int]") == SBSV_OK, "add boxed custom schema");
    failed |= assert_true(sbsv_parser_loads(parser, "[obj] [v 123]\n") == SBSV_OK, "parse boxed custom type");

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        value = sbsv_row_get(row, "v");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_CUSTOM, "custom value should have custom type");
        if (value != NULL && value->type == SBSV_VALUE_CUSTOM) {
            boxed = (custom_boxed_int*)value->data.custom_ptr;
            failed |= assert_true(boxed != NULL && boxed->parsed == 123, "boxed custom value should match");
        }
    }

    sbsv_parser_free(parser);
    failed |= assert_true(g_custom_boxed_int_freed == 1, "custom destructor should be called once");
    return failed;
}

static int test_row_typed_getters(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row* row;
    const char* str_value;
    long long int_value = 0;
    double float_value = 0.0;
    int bool_value = 0;
    int int_valid = 0;
    int float_valid = 0;
    int bool_valid = 0;
    const sbsv_value_list* list_value;
    custom_boxed_int* boxed;

    g_custom_boxed_int_freed = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_custom_type(parser, "boxed_int", custom_boxed_int_parse, NULL) == SBSV_OK, "register boxed custom type");
    failed |= assert_true(
        sbsv_parser_add_schema(
            parser,
            "[typed] [s: str] [i: int] [f: float] [b: bool] [l: list[int]] [c: boxed_int]"
        ) == SBSV_OK,
        "add typed schema"
    );
    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[typed] [s hello] [i 42] [f 3.5] [b true] [l [1] [2]] [c 77]\n"
        ) == SBSV_OK,
        "parse typed row"
    );

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        failed |= assert_true(row != NULL, "row 0 exists");
        if (row != NULL) {
            str_value = sbsv_row_get_string(row, "s");
            failed |= assert_str_eq(str_value, "hello", "string getter");

            int_valid = 0;
            int_value = sbsv_row_get_int(row, "i", &int_valid);
            failed |= assert_true(int_valid == 1 && int_value == 42, "int getter");
            float_valid = 0;
            float_value = sbsv_row_get_float(row, "f", &float_valid);
            failed |= assert_true(float_valid == 1 && float_value == 3.5, "float getter");
            bool_valid = 0;
            bool_value = sbsv_row_get_bool(row, "b", &bool_valid);
            failed |= assert_true(bool_valid == 1 && bool_value == 1, "bool getter");

            list_value = sbsv_row_get_list(row, "l");
            failed |= assert_true(list_value != NULL && list_value->count == 2, "list getter count");
            if (list_value != NULL && list_value->count == 2) {
                failed |= assert_true(list_value->items[0].data.int_value == 1, "list getter item0");
                failed |= assert_true(list_value->items[1].data.int_value == 2, "list getter item1");
            }

            boxed = (custom_boxed_int*)sbsv_row_get_custom_ptr(row, "c");
            failed |= assert_true(boxed != NULL && boxed->parsed == 77, "custom pointer getter");

            failed |= assert_true(sbsv_row_get_string(row, "i") == NULL, "string getter type mismatch");
            int_valid = 1;
            int_value = sbsv_row_get_int(row, "s", &int_valid);
            failed |= assert_true(int_valid == 0 && int_value == 0, "int getter type mismatch");

            float_valid = 1;
            float_value = sbsv_row_get_float(row, "s", &float_valid);
            failed |= assert_true(float_valid == 0 && float_value == 0.0, "float getter type mismatch");

            bool_valid = 1;
            bool_value = sbsv_row_get_bool(row, "s", &bool_valid);
            failed |= assert_true(bool_valid == 0 && bool_value == 0, "bool getter type mismatch");

            int_value = sbsv_row_get_int(row, "i", NULL);
            failed |= assert_true(int_value == 42, "int getter should support NULL valid");
            float_value = sbsv_row_get_float(row, "f", NULL);
            failed |= assert_true(float_value == 3.5, "float getter should support NULL valid");
            bool_value = sbsv_row_get_bool(row, "b", NULL);
            failed |= assert_true(bool_value == 1, "bool getter should support NULL valid");
        }
    }

    sbsv_parser_free(parser);
    failed |= assert_true(g_custom_boxed_int_freed == 1, "typed getter custom value should be freed");
    return failed;
}

static int test_parser_v020_string_rules(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    const sbsv_row* row;
    const char* value;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [value: str]") == SBSV_OK, "add string schema");
    failed |= assert_true(
        sbsv_parser_loads(
            parser,
            "[data] [value \"[internal] \\\"quote\\\"\"]\n"
            "[data] [value [balanced] value]\n"
            "[data] [value internal \"quote]\n"
        ) == SBSV_OK,
        "parse v0.2 string forms"
    );

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        value = sbsv_row_get_string(row, "value");
        failed |= assert_str_eq(value, "[internal] \"quote\"", "quoted brackets and quote");
        row = sbsv_parser_row_at(parser, 1);
        value = sbsv_row_get_string(row, "value");
        failed |= assert_str_eq(value, "[balanced] value", "balanced unquoted brackets");
        row = sbsv_parser_row_at(parser, 2);
        value = sbsv_row_get_string(row, "value");
        failed |= assert_str_eq(value, "internal \"quote", "literal quote in unquoted value");
    }

    sbsv_parser_free(parser);
    return failed;
}

static int test_parser_ignore_prefix_and_detached_line(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;
    sbsv_row* row = NULL;
    const sbsv_value* value;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_ignore_prefix(parser, "[$timestamp] [$level]", 1) == SBSV_OK, "add ignored prefix");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[necessary] [from] [this: str]") == SBSV_OK, "add prefixed schema");
    failed |= assert_true(
        sbsv_parser_parse_line_detached(
            parser,
            "[2024-03-04 13:22:56] [DEBUG] [necessary] [from] [this part]",
            1,
            &row
        ) == SBSV_OK,
        "detached line parse should succeed"
    );

    if (!failed) {
        failed |= assert_true(row != NULL, "detached row should be returned");
        failed |= assert_str_eq(sbsv_row_schema_name(row), "necessary$from", "detached row schema");
        failed |= assert_true(row->id == (size_t)-1, "detached row id should be sentinel");
        value = sbsv_row_get(row, "$timestamp");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_STRING, "timestamp should be captured");
        if (value != NULL && value->type == SBSV_VALUE_STRING) {
            failed |= assert_str_eq(value->data.string_value, "2024-03-04 13:22:56", "timestamp capture");
        }
        value = sbsv_row_get(row, "$level");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_STRING, "level should be captured");
        if (value != NULL && value->type == SBSV_VALUE_STRING) {
            failed |= assert_str_eq(value->data.string_value, "DEBUG", "level capture");
        }
        value = sbsv_row_get(row, "this");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_STRING, "body should be parsed");
        if (value != NULL && value->type == SBSV_VALUE_STRING) {
            failed |= assert_str_eq(value->data.string_value, "part", "body value");
        }
        failed |= assert_true(sbsv_parser_row_count(parser) == 0, "detached parse should not append");
    }

    sbsv_row_free(row);
    sbsv_parser_free(parser);
    return failed;
}

static int test_body_parser(void) {
    sbsv_body_parser* parser = sbsv_body_parser_new();
    int failed = 0;
    sbsv_row* row = NULL;
    const sbsv_value* value;

    failed |= assert_true(parser != NULL, "body parser should be created");
    failed |= assert_true(sbsv_body_parser_set_schema(parser, "[id?: int] [value: int]") == SBSV_OK, "set body schema");
    failed |= assert_true(sbsv_body_parser_parse(parser, "[id] [value 2]", &row) == SBSV_OK, "parse body");

    if (!failed) {
        value = sbsv_row_get(row, "id");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_NULL, "nullable first body field should be allowed");
        value = sbsv_row_get(row, "value");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_INT && value->data.int_value == 2, "body int value");
    }

    sbsv_row_free(row);
    sbsv_body_parser_free(parser);
    return failed;
}

static int test_schema_validation_v020(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[bad.name] [id: int]") == SBSV_ERR_INVALID_ARG, "invalid schema name should fail");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[node] [bad.name: int]") == SBSV_ERR_INVALID_ARG, "invalid field name should fail");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[node] [bad.sub] [id: int]") == SBSV_ERR_INVALID_ARG, "invalid sub-schema name should fail");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[node] [id?: int]") == SBSV_ERR_INVALID_ARG, "nullable first full-line field should fail");
    sbsv_parser_free(parser);

    parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    failed |= assert_true(parser != NULL, "parser should be recreated");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[graph] [node] [id: int]") == SBSV_OK, "add graph node");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[graph] [id: int]") == SBSV_ERR_INVALID_ARG, "root/sub-schema conflict should fail");
    sbsv_parser_free(parser);

    return failed;
}

static int test_parser_big_int(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    const sbsv_row* row;
    const sbsv_value* value;
    int failed = 0;

    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [value: int]") == SBSV_OK, "add big integer schema");
    failed |= assert_true(
        sbsv_parser_loads(parser, "[data] [value 9223372036854775808]\n") == SBSV_OK,
        "parse integer outside long long range"
    );

    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        value = sbsv_row_get(row, "value");
        failed |= assert_true(value != NULL && value->type == SBSV_VALUE_BIG_INT, "large integer should retain its decimal representation");
        failed |= assert_str_eq(sbsv_row_get_big_int(row, "value"), "9223372036854775808", "large integer value");
    }

    sbsv_parser_free(parser);
    return failed;
}

static int test_integer_boundaries(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    const sbsv_row* row;
    int failed = 0;
    int valid = 0;
    failed |= assert_true(sbsv_parser_add_schema(parser,
        "[n] [min: int] [below: int] [above: int] [wide: hex] [big: hex]") == SBSV_OK,
        "integer boundary schema");
    failed |= assert_true(sbsv_parser_loads(parser,
        "[n] [min -9223372036854775808] [below -9223372036854775809] "
        "[above +9223372036854775808] [wide +0XFFFFFFFFFFFFFFFF] "
        "[big \"-0x10000000000000000\"]") == SBSV_OK, "integer boundary values");
    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        failed |= assert_true(sbsv_row_get_int(row, "min", &valid) == (-9223372036854775807LL - 1)
            && valid, "minimum signed integer");
        failed |= assert_str_eq(sbsv_row_get_big_int(row, "below"), "-9223372036854775809",
            "negative decimal outside signed range");
        failed |= assert_str_eq(sbsv_row_get_big_int(row, "above"), "+9223372036854775808",
            "positive decimal outside signed range");
        failed |= assert_true(sbsv_row_get_uint(row, "wide", &valid) == 0xffffffffffffffffULL
            && valid, "maximum unsigned hex");
        failed |= assert_str_eq(sbsv_row_get_big_int(row, "big"), "-0x10000000000000000",
            "quoted hex outside unsigned range");
    }
    failed |= assert_true(sbsv_parser_loads(parser,
        "[n] [min 18446744073709551616x] [below 0] [above 0] [wide 0] [big 0]") == SBSV_ERR_INVALID_ARG,
        "overflow must not skip trailing invalid digits");
    sbsv_parser_free(parser);
    return failed;
}

static int test_schema_gaps_and_utf8_spaces(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0, valid = 0;
    const char* broken = "[graph] [] [node] [id 1]";
    const char* schema = "[graph] [node] [id: int]";
    failed |= assert_true(sbsv_parser_add_schema(parser, schema) == SBSV_OK, "graph schema");
    failed |= assert_true(sbsv_parser_parse_line(parser, broken, 1) == SBSV_OK,
        "skip invalid gap in schema path");
    failed |= assert_true(sbsv_parser_loads(parser,
        "[graph] [\xe3\x80\x80] [node] [id 2]\n"
        "\xc2\xa0# [graph] [node] [id 3]\n"
        "[graph] [node] [] [id 4]\n"
        "[\xe2\x80\x83graph\xc2\xa0] [node] [id\xc2\xa0" "5]") == SBSV_OK,
        "recognize UTF-8 token separators and comments");
    failed |= assert_true(sbsv_parser_row_count(parser) == 2, "only uninterrupted paths match");
    if (!failed) {
        failed |= assert_true(sbsv_row_get_int(sbsv_parser_row_at(parser, 0), "id", &valid) == 4 && valid,
            "blank body token is ignored");
        failed |= assert_true(sbsv_row_get_int(sbsv_parser_row_at(parser, 1), "id", &valid) == 5 && valid,
            "nonbreaking space separates key and value");
    }
    sbsv_parser_free(parser);

    parser = sbsv_parser_new(SBSV_PARSER_NO_IGNORE_UNKNOWN);
    failed |= assert_true(sbsv_parser_add_schema(parser, schema) == SBSV_OK, "strict graph schema");
    failed |= assert_true(sbsv_parser_parse_line(parser, broken, 8) == SBSV_ERR_INVALID_ARG,
        "report broken schema path when unknown schemas are errors");
    failed |= assert_contains(sbsv_parser_last_error(parser), "line=8", "gap error line number");
    sbsv_parser_free(parser);
    return failed;
}

static int test_native_scalar_parity(void) {
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    int failed = 0, valid = 0;
    const sbsv_row* row;
    const sbsv_value_list* samples;
    failed |= assert_true(sbsv_parser_ignore_prefix(parser, "[LOG:DEBUG] [$code: int]", 1) == SBSV_OK,
        "register literal colon and typed capture");
    failed |= assert_true(sbsv_parser_add_schema(parser,
        "[m] [h: hex] [d: int] [b: bool] [n: null] [f: list[float]] [s: str]") == SBSV_OK,
        "scalar schema");
    failed |= assert_true(sbsv_parser_loads(parser,
        "[LOG:DEBUG] [\" 1_000 \"] [m] [h 0x_FF_FF] [d \" -12 \"] [b \" true\\t\"] "
        "[n \" null \"] [f [1_2.3_4e+1] [1e400] [1e-400]] [s \" text \"]") == SBSV_OK,
        "accept scalar whitespace, separators and float range limits");
    failed |= assert_true(sbsv_parser_row_count(parser) == 1, "scalar record retained");
    if (!failed) {
        row = sbsv_parser_row_at(parser, 0);
        failed |= assert_true(sbsv_row_get_int(row, "$code", &valid) == 1000 && valid, "prefix int");
        failed |= assert_true(sbsv_row_get_int(row, "h", &valid) == 65535 && valid, "hex separators");
        failed |= assert_true(sbsv_row_get_int(row, "d", &valid) == -12 && valid, "quoted int");
        failed |= assert_true(sbsv_row_get_bool(row, "b", &valid) && valid, "quoted bool");
        failed |= assert_true(sbsv_row_get(row, "n")->type == SBSV_VALUE_NULL, "quoted null");
        failed |= assert_str_eq(sbsv_row_get_string(row, "s"), " text ", "preserve quoted string");
        samples = sbsv_row_get_list(row, "f");
        failed |= assert_true(samples && samples->count == 3
            && samples->items[0].data.float_value == 123.4
            && isinf(samples->items[1].data.float_value)
            && samples->items[2].data.float_value == 0.0, "float range and digit separators");
    }
    sbsv_parser_free(parser);
    return failed;
}

static int test_strict_parser_syntax(void) {
    sbsv_token_list tokens;
    sbsv_parser* parser;
    int failed = 0;

    memset(&tokens, 0, sizeof(tokens));
    failed |= assert_true(
        sbsv_tokenize_line("[data]] [value 1]", &tokens) == SBSV_OK,
        "public tokenizer should retain best-effort unmatched closing behavior"
    );
    sbsv_free_token_list(&tokens);

    parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [value: float]") == SBSV_OK, "add strict parser schema");
    failed |= assert_true(
        sbsv_parser_loads(parser, "[data]] [value 1]\n") == SBSV_ERR_INVALID_ARG,
        "parser should reject unmatched closing brackets"
    );
    sbsv_parser_free(parser);

    parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    failed |= assert_true(parser != NULL, "parser should be created");
    failed |= assert_true(sbsv_parser_add_schema(parser, "[data] [value: float]") == SBSV_OK, "add float schema");
    failed |= assert_true(
        sbsv_parser_loads(parser, "[data] [value nan(payload)]\n") == SBSV_ERR_INVALID_ARG,
        "extended C float syntax should fail"
    );
    sbsv_parser_free(parser);
    return failed;
}

int main(void) {

    assert_no_error(test_escape_roundtrip(), "test_escape_roundtrip");
    assert_no_error(test_escape_examples(), "test_escape_examples");
    assert_no_error(test_tokenize_escape(), "test_tokenize_escape");
    assert_no_error(test_long_token_delimiters(), "test_long_token_delimiters");
    assert_no_error(test_tokenize_remove_noise(), "test_tokenize_remove_noise");
    assert_no_error(test_parser_basic(), "test_parser_basic");
    assert_no_error(test_parser_nullable_and_list(), "test_parser_nullable_and_list");
    assert_no_error(test_empty_list_values(), "test_empty_list_values");
    assert_no_error(test_parser_custom_type_and_registration_order(), "test_parser_custom_type_and_registration_order");
    assert_no_error(test_parser_builtin_hex(), "test_parser_builtin_hex");
    assert_no_error(test_parser_rejects_late_or_unknown_custom_types(), "test_parser_rejects_late_or_unknown_custom_types");
    assert_no_error(test_parser_duplicating_names_with_tags(), "test_parser_duplicating_names_with_tags");
    assert_no_error(test_parser_name_matching_ignores_unknown_in_order(), "test_parser_name_matching_ignores_unknown_in_order");
    assert_no_error(test_parser_group_and_index(), "test_parser_group_and_index");
    assert_no_error(test_parser_group_schema_realloc_safety(), "test_parser_group_schema_realloc_safety");
    assert_no_error(test_parser_ordered_query(), "test_parser_ordered_query");
    assert_no_error(test_ordered_repeated_schemas(), "test_ordered_repeated_schemas");
    assert_no_error(test_parser_get_rows_by_schema(), "test_parser_get_rows_by_schema");
    assert_no_error(test_parser_index_boundaries(), "test_parser_index_boundaries");
    assert_no_error(test_parser_unknown_schema_error_context(), "test_parser_unknown_schema_error_context");
    assert_no_error(test_parser_malformed_unknown_schema_lines(), "test_parser_malformed_unknown_schema_lines");
    assert_no_error(test_parser_error_detail_not_corrupted(), "test_parser_error_detail_not_corrupted");
    assert_no_error(test_parser_load_file_from_fp(), "test_parser_load_file_from_fp");
    assert_no_error(test_long_file_and_reused_tokens(), "test_long_file_and_reused_tokens");
    assert_no_error(test_parser_custom_void_pointer_type(), "test_parser_custom_void_pointer_type");
    assert_no_error(test_row_typed_getters(), "test_row_typed_getters");
    assert_no_error(test_parser_v020_string_rules(), "test_parser_v020_string_rules");
    assert_no_error(test_parser_ignore_prefix_and_detached_line(), "test_parser_ignore_prefix_and_detached_line");
    assert_no_error(test_body_parser(), "test_body_parser");
    assert_no_error(test_schema_validation_v020(), "test_schema_validation_v020");
    assert_no_error(test_parser_big_int(), "test_parser_big_int");
    assert_no_error(test_integer_boundaries(), "test_integer_boundaries");
    assert_no_error(test_schema_gaps_and_utf8_spaces(), "test_schema_gaps_and_utf8_spaces");
    assert_no_error(test_native_scalar_parity(), "test_native_scalar_parity");
    assert_no_error(test_strict_parser_syntax(), "test_strict_parser_syntax");

    printf("sbsv C tests passed\n");
    return 0;
}
