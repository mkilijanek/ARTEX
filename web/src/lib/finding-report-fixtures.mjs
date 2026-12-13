// Synthetic reports for the PDF export tests and benchmarks (issue #311). No real data. Every fixture ends with a
// sentinel line, and contains further sentinels (SENT-n) after each hard case, so a test can prove that nothing was
// dropped or clipped. `expected` lists strings that must survive text extraction (whitespace-insensitive).
const rep = (s, n) => s.repeat(n);
const words = (n, w = "alpha") => Array.from({ length: n }, (_, i) => `${w}${i}`).join(" ");

export const SENTINEL_END = "ZZ-SENTINEL-END-ZZ";

const polish = [
  "## Podsumowanie",
  "",
  "Zażółć gęślą jaźń. ZAŻÓŁĆ GĘŚLĄ JAŹŃ. Pchnąć w tę łódź jeża lub ośm skrzyń fig. Raport **syntetyczny** z `kodem` w linii.",
  "",
  "| Parametr | Wartość | Uwagi |",
  "|---|:-:|--:|",
  "| `q` | zażółć | wstrzyknięcie w parametrze wyszukiwania |",
  "| `X-Forwarded-For` | 127.0.0.1 | nagłówek zaufany bez weryfikacji |",
  "",
  `Pełny adres: https://www.acme.example/szukaj?q=${rep("zażółć-gęślą-jaźń-", 14)}&strona=1`,
  "",
  "```http",
  "GET /szukaj?q=zażółć%27%20OR%201=1-- HTTP/1.1",
  "Host: www.acme.example",
  `X-Long-Header: ${rep("ąęśćżźńół", 24)}`,
  "```",
  "",
  "<script>alert('not executed')</script>",
  "",
  ...Array.from(
    { length: 28 },
    (_, i) =>
      `## Krok ${i + 1}\n\nOpis kroku ${i + 1}: zażółć gęślą jaźń, analityk potwierdza wpływ.\n\n- sprawdzenie odpowiedzi serwera\n- porównanie z żądaniem bazowym\n`,
  ),
  `Koniec: ${SENTINEL_END}`,
  "",
].join("\n");

const wideTable = [
  "## Wide table",
  "",
  `| ${Array.from({ length: 14 }, (_, i) => `Col${i}`).join(" | ")} |`,
  `|${rep("---|", 14)}`,
  ...Array.from({ length: 3 }, (_, r) => `| ${Array.from({ length: 14 }, (_, i) => `cell-${r}-${i}`).join(" | ")} |`),
  "",
  "SENT-WIDE",
  "",
  `Table with a long token: | here`,
  "",
  `| Key | Value |\n|---|---|\n| id | ${rep("A", 300)} |\n| url | https://example.test/${rep("seg/", 120)}end |\n`,
  "SENT-LONGTOKEN",
  "",
  SENTINEL_END,
  "",
].join("\n");

const hugeHeader = [
  "## Huge header",
  "",
  `| ${words(900, "h")} | b |`,
  "|---|---|",
  "| x | y |",
  "",
  "SENT-HUGEHEADER",
  "",
  "## Huge row",
  "",
  `| h1 | h2 |\n|---|---|\n| ${words(12000, "row")} | tail-cell |\n| after | SENT-ROW-AFTER |\n`,
  "SENT-HUGEROW",
  "",
  SENTINEL_END,
  "",
].join("\n");

const nested = [
  "# Nested",
  "",
  "- level 1 a",
  "  - level 2 a",
  "    - level 3 a",
  "      - level 4 a",
  "        - level 5 a",
  "          - level 6 a",
  "            - level 7 a",
  "              - level 8 a",
  "                - level 9 SENT-DEEP",
  "  - level 2 b with table:",
  "",
  "    | k | v |",
  "    |---|---|",
  "    | a | SENT-NESTED-TABLE |",
  "",
  "1. first",
  "   1. inner ordered SENT-ORDERED",
  "2. second",
  "",
  "> quote level 1",
  "> > quote level 2 SENT-QUOTE",
  "",
  "- [x] done task",
  "- [ ] open task SENT-TASK",
  "",
  `Long URL: https://example.test/${rep("path/", 400)}?q=SENT-URL`,
  "",
  SENTINEL_END,
  "",
].join("\n");

// Characters that must never be silently changed. U+XXXX are written with escapes so this file stays printable.
const U = (...cps) => String.fromCodePoint(...cps);
const unicode = [
  "## Unicode",
  "",
  `NFC: ${U(0xe9)} | NFD: e${U(0x301)} | two marks: z${U(0x301, 0x323)} | SENT-NFC`,
  "",
  `Unsupported repeated: ${rep(U(0x4e2d), 5)} then ${rep(U(0x5d0), 3)} and ${rep(U(0x627), 2)} SENT-REPEAT`,
  "",
  `Invisible: a${U(0x200b)}b${U(0x200b)}c ZWJ a${U(0x200d)}b bidi ${U(0x202e)}txt${U(0x202c)} nbsp a${U(0xa0)}b soft${U(0xad)}hyphen SENT-INVISIBLE`,
  "",
  "```text",
  "plain  two spaces",
  "    four leading spaces",
  "tab\there\tand\t\ttwo tabs",
  `trail   `,
  "",
  "",
  `after empty lines ${U(0x200b)} zwsp ${U(0x4e2d)} cjk SENT-CODE`,
  "```",
  "",
  `Inline \`a  b   c\` and \`${U(0x4e2d)}\` SENT-INLINE`,
  "",
  `Ligature-looking text: fi fl ffi -> => != <= SENT-LIGATURE`,
  "",
  SENTINEL_END,
  "",
].join("\n");

const longIdentifiers = [
  "## Identifiers",
  "",
  `Token: ${rep("Z", 700)} SENT-TOKEN`,
  "",
  `Mono: \`${rep("m", 700)}\` SENT-MONO`,
  "",
  "```text",
  rep("c", 900),
  "```",
  "SENT-CODELONG",
  "",
  `| a | b |\n|---|---|\n| ${rep("q", 150)} | ${rep("w", 150)} |\n`,
  "SENT-CELLLONG",
  "",
  SENTINEL_END,
  "",
].join("\n");

const manyPages = [
  "# Long",
  "",
  ...Array.from({ length: 700 }, (_, i) => `Paragraph ${i}: ${words(60, "w")}\n`),
  SENTINEL_END,
  "",
].join("\n");

export const fixtures = {
  polish: {
    report: polish,
    expected: [
      "Zażółć gęślą jaźń",
      "wstrzyknięcie w parametrze wyszukiwania",
      "Host: www.acme.example",
      "<script>alert('not executed')</script>",
      "Krok 28",
      SENTINEL_END,
    ],
  },
  wideTable: { report: wideTable, expected: ["SENT-WIDE", "cell-2-13", rep("A", 300), "SENT-LONGTOKEN", SENTINEL_END] },
  hugeHeader: {
    report: hugeHeader,
    expected: ["h899", "SENT-HUGEHEADER", "row11999", "tail-cell", "SENT-ROW-AFTER", "SENT-HUGEROW", SENTINEL_END],
  },
  nested: {
    report: nested,
    expected: ["SENT-DEEP", "SENT-NESTED-TABLE", "SENT-ORDERED", "SENT-QUOTE", "SENT-TASK", "SENT-URL", SENTINEL_END],
  },
  unicode: {
    report: unicode,
    expected: ["SENT-NFC", "SENT-REPEAT", "SENT-INVISIBLE", "SENT-CODE", "SENT-INLINE", "SENT-LIGATURE", SENTINEL_END],
  },
  longIdentifiers: {
    report: longIdentifiers,
    expected: [
      rep("Z", 700),
      rep("m", 700),
      rep("c", 900),
      rep("q", 150),
      rep("w", 150),
      "SENT-TOKEN",
      "SENT-MONO",
      "SENT-CODELONG",
      "SENT-CELLLONG",
      SENTINEL_END,
    ],
  },
  manyPages: { report: manyPages, expected: ["Paragraph 0:", "Paragraph 699:", SENTINEL_END] },
};
