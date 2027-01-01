"use client";

import type * as React from "react";

import ReactMarkdown, { type Components, defaultUrlTransform, type UrlTransform } from "react-markdown";
import remarkGfm from "remark-gfm";

import { blockedImageLabel, markdownImage } from "@/lib/markdown-media.mjs";

// Tailwind-styled element overrides (no typography plugin in this project, so we
// style each element). `node` is stripped — it's not a valid DOM attribute.
const components: Components = {
  h1: ({ node, ...p }) => <div className="mt-2.5 text-base font-semibold" {...p} />,
  h2: ({ node, ...p }) => <div className="mt-2 text-sm font-semibold" {...p} />,
  h3: ({ node, ...p }) => <div className="mt-1.5 text-sm font-medium text-foreground/90" {...p} />,
  h4: ({ node, ...p }) => <div className="mt-1.5 text-sm font-medium text-foreground/90" {...p} />,
  p: ({ node, ...p }) => <p className="leading-relaxed" {...p} />,
  ul: ({ node, ...p }) => <ul className="my-1 list-disc space-y-0.5 pl-5" {...p} />,
  ol: ({ node, ...p }) => <ol className="my-1 list-decimal space-y-0.5 pl-5" {...p} />,
  strong: ({ node, ...p }) => <strong className="font-semibold" {...p} />,
  a: ({ node, ...p }) => (
    <a className="text-primary underline underline-offset-2" target="_blank" rel="noreferrer" {...p} />
  ),
  hr: () => <hr className="my-2 border-border" />,
  blockquote: ({ node, ...p }) => (
    <blockquote className="my-1 border-l-2 border-border pl-2.5 text-muted-foreground" {...p} />
  ),
  pre: ({ node, ...p }) => (
    <pre className="my-1.5 overflow-auto rounded-md bg-muted/70 p-2.5 text-xs leading-relaxed" {...p} />
  ),
  code: ({ node, className, children, ...rest }) => {
    const block = /language-/.test(className || "");
    return block ? (
      <code className={"font-mono text-xs " + (className || "")} {...rest}>
        {children}
      </code>
    ) : (
      <code className="break-all rounded bg-muted px-1 py-0.5 font-mono text-[0.85em]" {...rest}>
        {children}
      </code>
    );
  },
  table: ({ node, ...p }) => (
    <div className="my-1.5 overflow-x-auto">
      <table className="w-full border-collapse text-xs" {...p} />
    </div>
  ),
  th: ({ node, ...p }) => <th className="border border-border bg-muted/60 px-2 py-1 text-left font-medium" {...p} />,
  td: ({ node, ...p }) => <td className="border border-border px-2 py-1 align-top" {...p} />,
  // Agent-written Markdown must not make the browser fetch anything (GHSA-p3h6): only inline raster data images
  // render; any other image becomes a text placeholder, and an http(s) one can be opened by an explicit click.
  img: ({ src, alt }) => {
    const image = markdownImage(src);
    if (image.kind === "inline") {
      return <img src={image.src} alt={alt ?? ""} className="inline max-w-full" />;
    }
    let source: React.ReactNode = null;
    if (image.openable) {
      source = (
        <>
          {" "}
          <a
            className="break-all text-primary underline underline-offset-2"
            href={image.url}
            target="_blank"
            rel="noopener noreferrer"
          >
            {image.url}
          </a>
        </>
      );
    } else if (image.url) {
      source = <span className="break-all"> ({image.url})</span>;
    }
    return (
      <span className="rounded bg-muted px-1 py-0.5 text-xs text-muted-foreground" data-blocked-image="">
        {blockedImageLabel(alt)}
        {source}
      </span>
    );
  },
};

// Image sources reach the img renderer above unchanged, which decides what may load (the default transform would
// blank data: images and hide what a blocked source was); every other URL gets react-markdown's default transform.
const urlTransform: UrlTransform = (url, key, node) =>
  key === "src" && node.tagName === "img" ? url : defaultUrlTransform(url);

export function Markdown({ text }: { text: string }) {
  return (
    <div className="min-w-0 space-y-1.5 text-sm [&>*:first-child]:mt-0">
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={components} urlTransform={urlTransform}>
        {text}
      </ReactMarkdown>
    </div>
  );
}
