// The command a shell tool call runs, as the panel shows it (GHSA-cv78-933w-hmmg). The tools decode input with Go's
// encoding/json, which maps a key to the `command` field ignoring case. A stored record (JSONB) can hold "command" and
// "COMMAND" side by side and keeps neither their order nor which one ran, so with more than one such key no command is
// presented: the full request JSON stays visible. The guard refuses such input since GHSA-cv78. "command" has no k or
// s, so the Unicode folds of the Kelvin sign and the long s cannot apply and toLowerCase is enough.
export function toolCommand(input: unknown): string | undefined {
  if (!input || typeof input !== "object") return undefined;
  const keys = Object.keys(input).filter((k) => k.toLowerCase() === "command");
  const value = keys.length === 1 ? (input as Record<string, unknown>)[keys[0]] : undefined;
  return typeof value === "string" ? value : undefined;
}
