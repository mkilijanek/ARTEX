// The command a shell tool call runs, as the panel shows it (GHSA-cv78-933w-hmmg).
//
// The server's tools decode their input with Go's encoding/json, which maps a key to the `command` field ignoring
// case, and the last such key wins. A stored record (JSONB) can hold "command" and "COMMAND" side by side and keeps
// neither their order nor which one ran. Reading only the exact key "command" could then show a harmless command next
// to the one that ran. The guard refuses such input since GHSA-cv78; for older records the panel names the ambiguity
// and shows no single command.

export type ToolCommand =
  | { kind: "none" }
  | { kind: "command"; command: string }
  | { kind: "ambiguous"; keys: string[] };

// Go folds case with Unicode simple folding: the Kelvin sign and the long s fold to k and s. "command" has neither,
// but a key is compared in both directions so no such form slips through.
function foldsTo(key: string, field: string): boolean {
  return key.toLowerCase() === field || key.toUpperCase() === field.toUpperCase();
}

export function toolCommand(input: unknown, field = "command"): ToolCommand {
  if (input === null || typeof input !== "object" || Array.isArray(input)) return { kind: "none" };
  const keys = Object.keys(input).filter((k) => foldsTo(k, field));
  if (keys.length > 1) return { kind: "ambiguous", keys };
  if (keys.length === 0) return { kind: "none" };
  const value = (input as Record<string, unknown>)[keys[0]];
  return typeof value === "string" ? { kind: "command", command: value } : { kind: "none" };
}
