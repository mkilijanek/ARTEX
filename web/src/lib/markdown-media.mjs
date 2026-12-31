// Images in rendered agent and report Markdown (GHSA-p3h6-j5w2-883w). A Markdown image is written by an agent from
// target content; loading it would send a request to a URL of the writer's choosing as soon as an operator opens the
// view. Only an inline raster data: image is shown (it fetches nothing). Every other source (http, https,
// protocol-relative, same-origin paths, blob:, SVG, anything unparsable) is replaced by a placeholder that names it as
// text; an http(s) URL may be opened in a new tab by an explicit click. The PDF export does the same
// (finding-report-model.mjs: "[image: alt] (url)").

const INLINE = /^data:image\/(?:png|jpeg|gif|webp);base64,[a-z0-9+/=\s]*$/i;

/**
 * @param {unknown} src
 * @returns {{ kind: "inline", src: string } | { kind: "blocked", url: string, openable: boolean }}
 */
export function markdownImage(src) {
  const url = typeof src === "string" ? src.trim() : "";
  if (INLINE.test(url)) return { kind: "inline", src: url };
  let openable = false;
  try {
    const u = new URL(url);
    openable = u.protocol === "http:" || u.protocol === "https:";
  } catch {
    openable = false;
  }
  return { kind: "blocked", url, openable };
}

/** The placeholder text of a blocked image, like the PDF export's. @param {unknown} alt */
export function blockedImageLabel(alt) {
  const a = typeof alt === "string" ? alt.trim() : "";
  return `[image: ${a || "untitled"}]`;
}
