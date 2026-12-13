# UX accessibility regression suite (issue #287, UX-024)

Status: slice 1 (static layer) plus slice 2 (rendered layer, Playwright and axe; see "Rendered layer"). Baseline source SHA: a0c1d85e (`origin/main` when this was recorded).

## What exists and what does not

`web/package.json` has no browser test tool: no Playwright, Cypress, axe, jsdom or Testing Library, and CI (`web` job)
runs `npx tsc --noEmit`, `npm test` (`node --test src/lib/*.test.mjs`) and `npm run build:static` on Node 22 only.
This slice therefore adds only what runs inside that infrastructure with the existing `typescript` devDependency.
No dependency was added.

| Layer | State |
| --- | --- |
| Static JSX rules (`web/src/lib/a11y-static.mjs`) | PASS, in `npm test` |
| Ratcheting baseline (`web/src/lib/a11y-baseline.json`) | PASS, in `npm test` |
| Document and primitive checks (html lang, focus-managing modal primitives, focus-visible on Button) | PASS |
| Rendered keyboard traversal (no trap, visible stops, Shift+Tab), dialog focus trap/Escape/focus return, focus kept across polling | PASS on Chromium and Firefox (`web/e2e/a11y-keyboard.spec.ts`) |
| axe scan, tags wcag2a/wcag2aa/wcag21a/wcag21aa/wcag22aa, 33 routes x (admin light, admin dark, analyst light) incl. contrast | RUN, ratcheted against a Chromium baseline of known violations (916 nodes in 96 combinations); not a pass, see "Rendered layer" |
| Visible focus indicator as rendered | RUN: 5 stops without an indicator on `/function/tasks/` in the first 70 Tab stops, ratcheted |
| 200 percent zoom / reflow | APPROXIMATED by viewports 640x360 and 320x256 CSS px: no page-level horizontal scroll on any route (data tables scroll inside their own container). Real browser zoom, text spacing 1.4.12: NOT_RUN |
| Screen-reader smoke on tasks, findings, traffic, approvals, settings | NOT_RUN: manual |

## Static rules

Each finding is `(rule, file, line)`; the baseline stores counts per `rule|file` (not lines, so unrelated edits do
not move it).

- `img-alt`, `icon-only-name`, `control-no-name` (WCAG 1.1.1, 1.3.1, 4.1.2). A placeholder counts as a name here, which
  is weaker than a label. A bare `id` is also accepted although it names a control only when a `<label htmlFor>` points
  at it; the rule only catches controls with no name signal at all, so real misses are possible.
- `click-on-static` (2.1.1): `onClick` on div/span/li/tr/td/p/section/article/svg without `role`, `tabIndex` and a key handler (`onKeyDown`/`onKeyUp`/`onKeyPress`); a focusable `role=button` that ignores Enter and Space still fails.
- `positive-tabindex` (2.4.3), `outline-no-focus` (2.4.7), `custom-dialog` (2.4.3).

Each rule has a positive and a negative fixture in `a11y-static.test.mjs`, so a broken rule cannot make the baseline
look clean. The scan is sorted and uses no clock or randomness.

## Baseline (seeded numbers are counts of violations, not conformance)

Recorded on the SHA above with `node --test src/lib/a11y-static.test.mjs`: 87 findings in total, by rule
`icon-only-name` 37, `control-no-name` 34, `outline-no-focus` 11, `click-on-static` 5. The authoritative numbers are the ones in
`a11y-baseline.json`; this paragraph is a snapshot.

The test fails when any `rule|file` count grows (new violation: fix it, do not raise the baseline) and also when one
shrinks (tighten the baseline with `UPDATE_A11Y_BASELINE=1 npm test` and review the JSON diff). Defects found here
belong to the owning UX issue of the page; none was fixed in this slice.

## Known defects recorded

- `globals.css` has no global `prefers-reduced-motion` rule, and `motion-reduce:`/`motion-safe:` are used nowhere in `web/src`. The built CSS honors the preference only for the `shimmer` utility, so spinners, accordion/dialog animations and transitions are not covered (verified by grepping the `build:static` CSS; actual rendered behavior NOT_RUN). `a11y-static.test.mjs` pins this; adding the rule flips the test
  on purpose so the note and the test are removed together.

## Not claimed

Static rules and any future axe-style scan are partial. Passing them is not WCAG 2.2 AA conformance. Conformance needs
the manual checklist below, run per release on a real browser.

## Manual checklist (template, to be filled per run)

Record: source SHA, browser and version, viewport, zoom, role (analyst, admin), mock mode (`NEXT_PUBLIC_MOCK=1`, no
live panel, no keys), date, and PASS / FAIL / NOT_RUN with the observed result for each:

1. Keyboard only: filter, row select, open and close dialog, confirm, export, denied admin action (analyst role).
2. Focus visible on every stop; no trap; focus returns to the trigger after a dialog or sheet closes.
3. Focus is not lost when a poll refreshes the list.
4. Text plus icon, not color alone, for severity and status.
5. Light and dark contrast; 200 percent zoom and 320 px reflow without two-axis scrolling.
6. Reduced motion honored (currently a known defect).
7. Screen-reader smoke on tasks, findings, traffic, approvals, settings.

## Rendered layer (Playwright + axe, owner-approved devDependencies)

Decision of the owner: `@playwright/test` 1.66.0 and `@axe-core/playwright` 4.14.1 (axe-core 4.14.1), exact versions
pinned in `web/package.json` and `package-lock.json`, devDependencies only. Chromium is the primary profile and the only
one that owns baselines; Firefox runs the same specs as a compatibility profile (its axe scans fail on growth against the
Chromium baseline but not on shrink). Recorded with Chromium 160.0.8195.19 and Firefox 162.0 on Linux, Node 22.

- App under test: `NEXT_PUBLIC_MOCK=1 npm run build:static` (synthetic in-process mock, no backend, no keys), served by
  `web/e2e/static-server.mjs` (127.0.0.1 only, no extra dependency). Roles come from the mock's own switch
  (`sessionStorage artex_mock_role`: admin or analyst); the theme from the `theme_mode` cookie.
- Run: `npm run build:mock && npx playwright install chromium firefox && npx playwright test --project=chromium`
  (`npm run e2e:install`, `npm run e2e:a11y`). In CI: `.github/workflows/web-a11y-e2e.yml`, only for `web/**`
  changes, a separate workflow with a browser cache and a 25 minute limit per browser; existing jobs are untouched.
- `a11y-axe.spec.ts`: every exported route (33, discovered from `web/out`) as admin light, admin dark and analyst light,
  with reduced motion emulated so contrast sampling is stable. Counts violating nodes per rule and ratchets them in
  `e2e/baselines/axe.json`: a new rule or more nodes fails, fewer nodes fails on Chromium until the baseline is
  tightened (`UPDATE_A11Y_AXE_BASELINE=1 npx playwright test a11y-axe --project=chromium && node e2e/merge-baselines.mjs`).
  Baseline totals by rule (all combinations): button-name 254, color-contrast 327, target-size 153, aria-allowed-attr 97,
  nested-interactive 55, aria-progressbar-name 12, link-name 5, and single digits for others. The baseline JSON is
  authoritative. These are known defects to be fixed by the owning UX issues, not accepted conformance.
- `a11y-keyboard.spec.ts`: tab traversal (70 stops each on dashboard, findings, tasks), dialog focus (stays inside,
  Escape closes, focus returns to "New task"), focus not lost and typed text kept across polling (virtual clock,
  `page.clock`), analyst refused on an admin page with a keyboard path out and no admin navigation, admin sees it,
  the dark theme really applies, a `main` landmark exists. No skip link exists (first Tab stop is recorded as an attachment).
- `a11y-reflow.spec.ts`: 33 routes x 2 viewports.
- Reflow and zoom are an approximation: Playwright has no browser zoom, so the CSS viewport of a 200 percent (640 px) and
  400 percent (320 px) zoom is used and only page-level horizontal overflow is checked. `truncate`d text in narrow
  columns is cut off with an ellipsis (1.4.10 content loss is not judged by this check).
- Not covered by automation, still NOT_RUN: screen-reader behavior, real browser zoom and text spacing (1.4.12),
  reduced-motion as rendered, drag alternatives (2.5.7) beyond what axe reports, the interplay of focus with the
  command palette and sheets other than "New task", approvals and settings dialogs. Passing this suite is not
  WCAG 2.2 AA conformance: axe finds only a part of the failures, and it reports "incomplete" checks (some contrast
  cases) that need a human.
- Test environment isolation: the suite never reads production data or keys. The production image is unchanged: the
  `web` stage of `Dockerfile` runs `npm ci --ignore-scripts` (no browser download; Playwright browsers are only
  fetched by an explicit `playwright install`) and only `web/out` is copied into the final image (`COPY --from=web
  /src/web/out`); `release.yml` does not install Playwright. The Playwright already present in the `Dockerfile` runtime
  stages is the pre-existing browser MCP and is unrelated.
