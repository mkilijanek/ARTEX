# Vendored OpenAPI 3.1 JSON Schemas (test-only, #325 M1)

These are the official OpenAPI Initiative schemas for OpenAPI 3.1.x documents. They are vendored byte for byte so that
the independent validation tests (`asm/api_openapi_oas31_schema_test.go`,
`server/asm_api_inventory_openapi_schema_test.go`) run offline. No test fetches anything: every `$ref` resolves from
these files or from the JSON Schema 2020-12 metaschemas embedded in the validator module
(`github.com/santhosh-tekuri/jsonschema/v6`, `metaschemas/draft/2020-12`). The loader refuses every other URL, and a
test proves it.

Fetched on 2026-12-16 from `https://spec.openapis.org/oas/3.1/<path>`. The bytes match
`github.com/OAI/spec.openapis.org` at commit `3cd33f33423f2a2e4efd66d137e48ea04f0e9b08` (`oas/3.1/<path>`). License:
Apache-2.0 (OpenAPI Initiative).

| File | `$id` (source URL) | Version | sha256 |
|---|---|---|---|
| `schema-base-2026-11-05.json` | `https://spec.openapis.org/oas/3.1/schema-base/2026-11-05` | 2026-11-05 | `1256f323406523ca05f00f873c2d6425147c0e9e62905b2afd373756cd885228` |
| `schema-2026-11-05.json` | `https://spec.openapis.org/oas/3.1/schema/2026-11-05` | 2026-11-05 | `4751a7777357b26b09a9a61b9addd08081de2e65cf80d3ae0df2b4cd931b2d7b` |
| `dialect-2024-11-10.json` | `https://spec.openapis.org/oas/3.1/dialect/2024-11-10` | 2024-11-10 | `647f32dfff64949d5020a28ecd1af4ffeffb1e9c695f861a52255a8004e07460` |
| `meta-2024-11-10.json` | `https://spec.openapis.org/oas/3.1/meta/2024-11-10` | 2024-11-10 | `80706a9a404affedbf84ac4dc1328c9ce0d2a00804cdfc4d95c0ddd0053121dd` |

The tests compile `schema-base`, which is `schema` plus validation of every Schema Object against the OAS 3.1 dialect
(`dialect`, which is the JSON Schema 2020-12 metaschema plus the OAS base vocabulary in `meta`). The plain `schema`
alone does not validate Schema Objects, so nested body schemas would pass unchecked.

Do not reformat these files. To update, fetch the newer dated files, replace them, update this table and the `$id` and
sha256 constants in both tests (`oas31Vendored`, `apiOAS31Vendored`), and check each sha256
(`sha256sum asm/testdata/oas31/*.json`).
