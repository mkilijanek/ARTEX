// Static accessibility rules over the JSX sources (issue #287, UX-024). Deterministic: it parses every .tsx file
// under src/ with the TypeScript compiler API (already a devDependency), applies a fixed rule set and returns
// findings sorted by file, line and rule. It needs no browser. It is a PARTIAL check: it cannot see rendered
// focus order, contrast or screen-reader output, so a clean run is never a WCAG conformance claim.

import ts from "typescript";

import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

export const RULES = {
  "img-alt": "<img> without an alt attribute (WCAG 1.1.1)",
  "icon-only-name":
    "button/link whose children are only icons has no aria-label, aria-labelledby, title or sr-only text (WCAG 4.1.2)",
  "click-on-static": "onClick on a non-interactive element without role, tabIndex and a key handler (WCAG 2.1.1)",
  "positive-tabindex": "tabIndex greater than 0 breaks the natural focus order (WCAG 2.4.3)",
  "outline-no-focus":
    "outline-none / focus:outline-none class string without a focus-visible: replacement (WCAG 2.4.7)",
  "control-no-name":
    "input/textarea/select without aria-label, aria-labelledby, id, title or a wrapping label (WCAG 1.3.1, 4.1.2)",
  "custom-dialog":
    'role="dialog" outside the shared dialog primitives, so focus trap and restore are not guaranteed (WCAG 2.4.3)',
};

const ICON_BUTTONS = new Set(["button", "Button", "a", "Link", "Toggle", "DropdownMenuTrigger", "TooltipTrigger"]);
const STATIC_TAGS = new Set(["div", "span", "li", "tr", "td", "p", "section", "article", "svg"]);
const CONTROLS = new Set(["input", "textarea", "select", "Input", "Textarea", "NativeSelect"]);
const LABELS = new Set(["label", "Label", "FieldLabel"]);

function walk(dir, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith(".tsx")) out.push(p);
  }
  return out;
}

const attrMap = (el) => {
  const m = new Map();
  let spread = false;
  for (const a of el.attributes.properties) {
    if (ts.isJsxAttribute(a)) m.set(a.name.getText(), a.initializer);
    else spread = true;
  }
  return { attrs: m, spread };
};

const strOf = (init) => {
  if (!init) return "";
  if (ts.isStringLiteral(init)) return init.text;
  if (ts.isJsxExpression(init) && init.expression) {
    const text = init.expression.getText();
    return text;
  }
  return "";
};

/** Scans one source text. `rel` is the forward-slash path used in findings. */
export function scanSource(rel, text) {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const icons = new Set();
  for (const st of sf.statements) {
    if (
      ts.isImportDeclaration(st) &&
      ts.isStringLiteral(st.moduleSpecifier) &&
      st.moduleSpecifier.text === "lucide-react"
    ) {
      const nb = st.importClause?.namedBindings;
      if (nb && ts.isNamedImports(nb)) for (const el of nb.elements) icons.add(el.name.text);
    }
  }
  const isIconTag = (n) => icons.has(n) || /Icon$/.test(n);
  const findings = [];
  const add = (node, rule) => {
    const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    findings.push({ file: rel, line: line + 1, rule });
  };
  const inDialogPrimitive = /(^|\/)components\/ui\/(dialog|alert-dialog|sheet|drawer|command|popover)\.tsx$/.test(rel);

  const visit = (node, labelDepth) => {
    let depth = labelDepth;
    if (ts.isJsxElement(node) && LABELS.has(node.openingElement.tagName.getText())) depth += 1;
    const el = ts.isJsxElement(node) ? node.openingElement : ts.isJsxSelfClosingElement(node) ? node : null;
    if (el) {
      const tag = el.tagName.getText();
      const { attrs, spread } = attrMap(el);
      if (tag === "img" && !attrs.has("alt") && !spread) add(el, "img-alt");
      if (attrs.has("tabIndex")) {
        const v = Number(strOf(attrs.get("tabIndex")).replace(/[{}]/g, ""));
        if (Number.isFinite(v) && v > 0) add(el, "positive-tabindex");
      }
      if (
        STATIC_TAGS.has(tag) &&
        attrs.has("onClick") &&
        !(
          attrs.has("role") &&
          attrs.has("tabIndex") &&
          (attrs.has("onKeyDown") || attrs.has("onKeyUp") || attrs.has("onKeyPress"))
        ) &&
        !spread
      )
        add(el, "click-on-static");
      if (
        CONTROLS.has(tag) &&
        !spread &&
        !["aria-label", "aria-labelledby", "id", "title", "placeholder"].some((k) => attrs.has(k))
      ) {
        const type = strOf(attrs.get("type"));
        if (depth === 0 && type !== "hidden") add(el, "control-no-name");
      }
      if (attrs.has("role") && strOf(attrs.get("role")) === "dialog" && !inDialogPrimitive) add(el, "custom-dialog");
      if (ICON_BUTTONS.has(tag) && ts.isJsxElement(node) && !spread) {
        const named = ["aria-label", "aria-labelledby", "title"].some((k) => attrs.has(k));
        const kids = node.children.filter((c) => !(ts.isJsxText(c) && c.containsOnlyTriviaWhiteSpaces));
        const onlyIcons =
          kids.length > 0 &&
          kids.every((c) => {
            const e = ts.isJsxElement(c) ? c.openingElement : ts.isJsxSelfClosingElement(c) ? c : null;
            return e && isIconTag(e.tagName.getText());
          });
        if (!named && onlyIcons) add(el, "icon-only-name");
      }
    }
    if (ts.isStringLiteralLike(node) || ts.isTemplateExpression(node)) {
      const s = ts.isStringLiteralLike(node) ? node.text : node.getText();
      if (
        /(^|\s)(focus:)?outline-none(\s|$|`)/.test(s) &&
        !/focus-visible:|focus:ring|focus:border|focus:bg|focus:shadow/.test(s) &&
        !/\bfocus-visible:outline-none\b/.test(s)
      )
        add(node, "outline-no-focus");
    }
    ts.forEachChild(node, (c) => visit(c, depth));
  };
  visit(sf, 0);
  return findings;
}

/** Scans every .tsx under `srcDir`. Findings are sorted, paths relative to `root` with forward slashes. */
export function scanTree(srcDir, root) {
  const all = [];
  for (const f of walk(srcDir)) {
    const rel = relative(root, f).split(sep).join("/");
    all.push(...scanSource(rel, readFileSync(f, "utf8")));
  }
  return all.sort((a, b) =>
    a.file === b.file ? a.line - b.line || (a.rule < b.rule ? -1 : 1) : a.file < b.file ? -1 : 1,
  );
}

/** Aggregates findings to { "<rule>|<file>": count } with sorted keys. */
export function countByRuleFile(findings) {
  const m = {};
  for (const f of findings) m[`${f.rule}|${f.file}`] = (m[`${f.rule}|${f.file}`] ?? 0) + 1;
  return Object.fromEntries(Object.entries(m).sort(([a], [b]) => (a < b ? -1 : 1)));
}
