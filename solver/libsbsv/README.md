# libsbsv
`libsbsv` is a standalone C99 library for parsing the SBSV (square bracket separated values) format.

## Build

From the `libsbsv` directory:

```shell
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Install
Install (`find_package`):

```shell
cmake --install build
```

Consume from another CMake project:

```cmake
find_package(sbsv CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE sbsv::sbsv)
```

Alternative (monorepo/submodule):

```cmake
git clone https://github.com/hsh814/sbsv.git
add_subdirectory(path/to/sbsv/libsbsv)
target_link_libraries(my_app PRIVATE sbsv::sbsv)
```

## Usage
```c
#include <sbsv.h>
#include <stdio.h>

int main(void) {
    const char* log =
        "[node] [id 1] [value 2]\n"
        "[node] [id 2] [value 3]\n"
        "[edge] [src 1] [dst 2] [value 6]\n";

    /* SBSV_PARSER_DEFAULT ignores unknown schemas; use SBSV_PARSER_NO_IGNORE_UNKNOWN to reject them. */
    sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
    if (parser == NULL) {
        return 1;
    }

    if (sbsv_parser_add_schema(parser, "[node] [id: int] [value: int]") != SBSV_OK ||
        sbsv_parser_add_schema(parser, "[edge] [src: int] [dst: int] [value: int]") != SBSV_OK ||
        sbsv_parser_loads(parser, log) != SBSV_OK) {
        fprintf(stderr, "Error: %s\n", sbsv_parser_last_error(parser));
        sbsv_parser_free(parser);
        return 1;
    }

    const sbsv_row** node_rows = NULL;
    size_t node_count = 0;
    if (sbsv_parser_get_rows(parser, "node", &node_rows, &node_count) == SBSV_OK) {
        for (size_t i = 0; i < node_count; i++) {
            const sbsv_row* row = node_rows[i];
            int id_ok = 0;
            int val_ok = 0;
            long long id = sbsv_row_get_int(row, "id", &id_ok);
            long long value = sbsv_row_get_int(row, "value", &val_ok);
            if (id_ok && val_ok) {
                printf("Node id=%lld value=%lld\n", id, value);
            }
        }
        sbsv_free_row_ref_array(node_rows);
    }

    const sbsv_row** edge_rows = NULL;
    size_t edge_count = 0;
    if (sbsv_parser_get_rows(parser, "edge", &edge_rows, &edge_count) == SBSV_OK) {
        for (size_t i = 0; i < edge_count; i++) {
            const sbsv_row* row = edge_rows[i];
            long long src = sbsv_row_get_int(row, "src", NULL);
            long long dst = sbsv_row_get_int(row, "dst", NULL);
            long long value = sbsv_row_get_int(row, "value", NULL);
            printf("Edge src=%lld dst=%lld value=%lld\n", src, dst, value);
        }
        sbsv_free_row_ref_array(edge_rows);
    }

    sbsv_parser_free(parser);
    return 0;
}
```

### Ignored Prefixes

Call `sbsv_parser_ignore_prefix()` before adding schemas. Literal prefix fields
must match exactly. Capture fields start with `$` (defaulting to `str`, or typed
such as `[$code: int]`) and are stored on each row only when `save_ignored` is
non-zero.

```c
sbsv_parser* parser = sbsv_parser_new(SBSV_PARSER_DEFAULT);
if (sbsv_parser_ignore_prefix(parser, "[$timestamp] [$level]", 1) != SBSV_OK ||
    sbsv_parser_add_schema(parser, "[necessary] [from] [this: str]") != SBSV_OK ||
    sbsv_parser_loads(
        parser,
        "[2024-03-04 13:22:56] [DEBUG] [necessary] [from] [this part]\n"
    ) != SBSV_OK) {
    fprintf(stderr, "Error: %s\n", sbsv_parser_last_error(parser));
    sbsv_parser_free(parser);
    return 1;
}

const sbsv_row* row = sbsv_parser_row_at(parser, 0);
if (row != NULL) {
    const char* level = sbsv_row_get_string(row, "$level");
    const char* value = sbsv_row_get_string(row, "this");
    printf("%s %s\n", level ? level : "", value ? value : "");
}
sbsv_parser_free(parser);
```

### Groups, Ordered Queries, And Range Queries

```c
sbsv_parser_add_schema(parser, "[data] [begin]");
sbsv_parser_add_schema(parser, "[data] [end]");
sbsv_parser_add_schema(parser, "[block] [data: int]");
sbsv_parser_add_group(parser, "data", "[data] [begin]", "[data] [end]");

/* After loading input: */
sbsv_index_range* ranges = NULL;
size_t range_count = 0;
if (sbsv_parser_get_group_indices(parser, "data", &ranges, &range_count) == SBSV_OK) {
    for (size_t i = 0; i < range_count; i++) {
        const sbsv_row** rows = NULL;
        size_t count = 0;
        if (sbsv_parser_get_rows_by_index(parser, "[block]", ranges[i], &rows, &count) == SBSV_OK) {
            for (size_t j = 0; j < count; j++) {
                printf("%lld\n", sbsv_row_get_int(rows[j], "data", NULL));
            }
            sbsv_free_row_ref_array(rows);
        }
    }
    sbsv_free_group_indices(ranges);
}

/* Or query rows across selected schemas in global input order: */
const char* schemas[2] = {"data$begin", "block"};
const sbsv_row** ordered = NULL;
size_t ordered_count = 0;
if (sbsv_parser_get_rows_in_order(parser, schemas, 2, &ordered, &ordered_count) == SBSV_OK) {
    /* Pass schemas=NULL, schema_count=0 to copy all rows in input order. */
    sbsv_free_row_ref_array(ordered);
}
```

### Custom Types

Register custom types with `sbsv_parser_add_custom_type()` (or
`sbsv_body_parser_add_custom_type()`) before adding schemas:

```c
static sbsv_status parse_boxed_int(const char* input, sbsv_value* out_value, void* user_data) {
    (void)user_data;
    char* end = NULL;
    long long* boxed = (long long*)malloc(sizeof(long long));
    if (boxed == NULL) {
        return SBSV_ERR_ALLOC;
    }
    *boxed = strtoll(input, &end, 10);
    if (*end != '\0') {
        free(boxed);
        return SBSV_ERR_INVALID_ARG;
    }
    return sbsv_value_set_custom_ptr(out_value, boxed, free);
}

/* Registration and retrieval: */
sbsv_parser_add_custom_type(parser, "boxed_int", parse_boxed_int, NULL);
sbsv_parser_add_schema(parser, "[obj] [v: boxed_int]");
/* ... after parsing: */
const long long* val = (const long long*)sbsv_row_get_custom_ptr(row, "v");
```

### Body Parser

Use `sbsv_body_parser` when the input has no schema name. The returned row is
owned by the caller and must be released with `sbsv_row_free()`.

```c
sbsv_body_parser* body = sbsv_body_parser_new();
sbsv_row* row = NULL;

if (sbsv_body_parser_set_schema(body, "[id?: int] [value: int]") == SBSV_OK &&
    sbsv_body_parser_parse(body, "[id] [value 2]", &row) == SBSV_OK) {
    /* sbsv_row_get(row, "id")->type == SBSV_VALUE_NULL */
    sbsv_row_free(row);
} else {
    fprintf(stderr, "Error: %s\n", sbsv_body_parser_last_error(body));
}

sbsv_body_parser_free(body);
```

### Detached Line Parsing

`sbsv_parser_parse_line_detached()` parses one full SBSV line using the parser's
schemas and ignored-prefix configuration without appending it to the parser's
stored result. `line_number` is recorded in error messages retrieved via
`sbsv_parser_last_error()`. On success, `*out_row` is either `NULL` (for an
empty, comment, or ignored unknown line) or a caller-owned `sbsv_row*`.

```c
sbsv_row* row = NULL;
if (sbsv_parser_parse_line_detached(parser, "[node] [id 1] [value 2]", 1, &row) == SBSV_OK) {
    if (row != NULL) {
        /* row->id is (size_t)-1 because it is not part of the parser result. */
        sbsv_row_free(row);
    }
}
```

### File Loading And Error Inspection

- `sbsv_parser_load_file(parser, fp)` parses lines from a `FILE*` until EOF and calls `sbsv_parser_finish()`.
- On failure (`SBSV_ERR_INVALID_ARG` or `SBSV_ERR_ALLOC`), use `sbsv_parser_last_error(parser)`, `sbsv_body_parser_last_error(body)`, and `sbsv_status_str(status)` for diagnostics.

## Validation Rules

- Names use `[A-Za-z0-9_-]`. Field tags use `$`, for example `node$0`.
- Empty lines, lines starting with `#` (after whitespace), and unbracketed text outside `[...]` are skipped/ignored.
- Whitespace uses the Unicode whitespace characters recognized by Python strings, encoded as UTF-8. A blank between schema components breaks the path: `[graph] [] [node]` is skipped by default or rejected with `SBSV_PARSER_NO_IGNORE_UNKNOWN`. Blank list elements are ignored, so `[src []]` denotes an empty list.
- Numeric fields accept underscores between digits and after the hexadecimal `0x` prefix. Quoted numbers, booleans, and nulls may contain surrounding whitespace. Float overflow and underflow produce the corresponding floating-point values rather than parse errors.
- Built-in types are `str`, `int`, `hex`, `float`, `bool`, and `null`.
  - `int`: values within `long long` use `SBSV_VALUE_INT` (`sbsv_row_get_int()`); values outside `long long` are kept as decimal strings with `SBSV_VALUE_BIG_INT` (`sbsv_row_get_big_int()`).
  - `hex`: parses without a callback. Values through `LLONG_MAX` (or signed negative within `long long`) use `SBSV_VALUE_INT` (`sbsv_row_get_int()`), values through `ULLONG_MAX` use `SBSV_VALUE_UINT` (`sbsv_row_get_uint()`), and wider values use `SBSV_VALUE_BIG_HEX` (`sbsv_row_get_big_int()`).
  - `float`: supports standard numbers plus `inf`, `infinity`, and `nan`; extended C syntax such as `nan(payload)` is rejected (`sbsv_row_get_float()`).
  - `bool`: case-insensitive `t`, `true`, `y`, `yes`, `1` and `f`, `false`, `n`, `no`, `0` (`sbsv_row_get_bool()`).
  - `null`: case-insensitive `"null"` (`SBSV_VALUE_NULL`).
- Custom types are parser-local, cannot replace built-ins, and must be registered before schemas.
- Unknown schema types and unknown list subtypes fail during schema registration.
- `sbsv_parser_ignore_prefix()` must be called before schemas are added.
- The first body field of a full-line schema cannot be nullable. `sbsv_body_parser` allows nullable first fields.
- Strings support quoted values and balanced unquoted brackets (`\b`, `\t`, `\n`, `\f`, `\r`, `\"`, `\\`, `\[`, `\]`). Unescaping happens during value conversion, not during tokenization.
- `sbsv_tokenize_line()` keeps best-effort unmatched-closing behavior; `sbsv_tokenize_line_strict()` rejects unmatched closing brackets. Parser entry points use the strict form.

## Ownership And Memory

- Objects returned by `sbsv_parser_new()` and `sbsv_body_parser_new()` are owned by the caller and freed with `sbsv_parser_free()` and `sbsv_body_parser_free()`.
- Rows returned by `sbsv_parser_row_at()` and row-query functions are owned by the parser. Do not free those rows; they remain valid until `sbsv_parser_clear_rows()`, `sbsv_parser_free()`, or further parsing that replaces or mutates parser state.
- Row reference arrays returned by `sbsv_parser_get_rows*()` are caller-owned arrays of parser-owned row pointers. Free the array with `sbsv_free_row_ref_array()`.
- Group index range arrays returned by `sbsv_parser_get_group_indices()` are caller-owned and freed with `sbsv_free_group_indices()`.
- Rows returned by `sbsv_parser_parse_line_detached()` and `sbsv_body_parser_parse()` are caller-owned and freed with `sbsv_row_free()`.
- Strings returned through row getters (`sbsv_row_get_string()`, `sbsv_row_get_big_int()`) are owned by their row. Strings allocated by `sbsv_escape_str()` and `sbsv_unescape_str()` are caller-owned and freed with `sbsv_free_string()`.
- `sbsv_tokenize_line()` and `sbsv_tokenize_line_strict()` store the pointer table and token bytes in one owned allocation recorded by `sbsv_token_list.allocation`. Token pointers alias that allocation: do not free individual tokens or `items`; release the complete list only with `sbsv_free_token_list()`.
- Custom values can store owned pointers with `sbsv_value_set_custom_ptr()`. Their `custom_free` callback runs from `sbsv_value_clear()`, `sbsv_row_free()`, `sbsv_parser_clear_rows()`, and `sbsv_parser_free()`.

The parser stores owned copies of schema names, field names, row values, tokenized strings, and custom values. Query APIs avoid copying rows by returning row references. `sbsv_parser_clear_rows()` releases parsed rows while retaining compiled schemas, custom types, groups, and allocated row capacities for parser reuse. With `SBSV_PARSER_DEFAULT` (the default unknown-ignoring mode), an unregistered root schema is rejected before full tokenization; pass `SBSV_PARSER_NO_IGNORE_UNKNOWN` to fail on unregistered schemas instead.

`sbsv_parser_get_rows_by_index()` uses binary search on the selected schema's row IDs and allocates only enough row references for the matches. Its range is inclusive at both ends; empty and reversed ranges return no rows. Query time is O(log n + k), with O(k) result memory for n schema rows and k matches.

## Thread Safety And Incremental Parsing

Separate parser instances can be used concurrently from different threads. A single `sbsv_parser` or `sbsv_body_parser` instance is not internally synchronized; guard shared instances with your own lock.

`sbsv_parser_parse_line()` supports incremental parsing and appends rows as each line arrives. Call `sbsv_parser_finish()` after the final line if you use groups that can end implicitly at end-of-input. `sbsv_parser_loads()` and `sbsv_parser_load_file()` call `sbsv_parser_finish()` automatically.

For more usage, see [tests/test_main.c](./tests/test_main.c).
