# UX accessibility regression suite (issue #287, UX-024)

Status: slice 1 (static layer). Baseline source SHA: a0c1d85e (`origin/main` when this was recorded).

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
| Rendered keyboard navigation, focus restore after dialog/split pane, focus kept across polling | NOT_RUN: needs a DOM and a browser |
| Contrast in light/dark, 200 percent zoom and reflow, visible focus as rendered | NOT_RUN: needs a browser |
| axe-like automated scan | NOT_RUN: no tool; needs a reviewed devDependency (see below) |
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

## Blocked: browser layer

A rendered suite needs a headless browser plus an axe engine (for example `@playwright/test` and `@axe-core/playwright`).
That adds a heavy dependency and a browser download to CI, and requires a separate review of the dependency and of the
CI runtime budget. Until the owner approves it, the rendered rows above stay NOT_RUN. Mock mode
(`NEXT_PUBLIC_MOCK=1`, `npm run build:static`) is already sufficient as the seeded synthetic app for it.
