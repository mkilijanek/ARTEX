// First import of the PDF worker (issue #311). The Markdown parser (micromark) decodes named character references with
// `decode-named-character-reference`, whose "browser" build asks the DOM (document.createElement("i").innerHTML) and is
// the one the bundler picks for a worker too, where there is no document. The worker therefore installs this minimal
// stand-in BEFORE the parser module is evaluated (imports run in order) and removes it again right afterwards (see the
// worker). It only answers "&name;" with the table of `character-entities`, exactly what the package's Node/worker
// build (index.js) does, so named references decode the same everywhere. It is never installed in the page.
import { characterEntities } from "character-entities";

const table = characterEntities as Record<string, string>;
const element = {
  text: "",
  set innerHTML(value: string) {
    const match = /^&([A-Za-z0-9]+);$/.exec(value);
    const decoded = match && Object.hasOwn(table, match[1]) ? table[match[1]] : undefined;
    this.text = decoded ?? value;
  },
  get textContent() {
    return this.text;
  },
};

(globalThis as unknown as { document?: unknown }).document = { createElement: () => element };
