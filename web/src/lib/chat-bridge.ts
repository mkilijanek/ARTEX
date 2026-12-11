// Pure helpers of System → Chat Bot, kept out of the page so they can be tested without a browser.
// The page lets the operator pick the chat app (Telegram or Signal); the choice is a view only. Each
// transport has its own saved configuration and its own Enabled switch, and switching the view saves nothing.

export type ChatTransportKind = "telegram" | "signal";

export const CHAT_TRANSPORTS: { kind: ChatTransportKind; label: string }[] = [
  { kind: "telegram", label: "Telegram" },
  { kind: "signal", label: "Signal" },
];

// A Signal account UUID in the canonical lower-case form the server accepts.
const SIGNAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function isSignalUUID(s: string): boolean {
  return SIGNAL_UUID.test(s);
}

// One ID per line, or separated by spaces or commas.
export function parseIDs(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// The transport the page shows first: Telegram, which is the default, unless only Signal is switched on.
export function initialTransport(bridges: { kind: string; enabled: boolean }[]): ChatTransportKind {
  const on = (k: string) => bridges.some((b) => b.kind === k && b.enabled);
  return on("signal") && !on("telegram") ? "signal" : "telegram";
}

// Adds a UUID to the text of the allowlist field, one per line, once.
export function addAllowedID(raw: string, id: string): string {
  const ids = parseIDs(raw);
  if (ids.includes(id)) return raw;
  return [...ids, id].join("\n");
}

// The entries of the allowlist text that the server would refuse for Signal, so the form can say so before a save.
export function invalidSignalIDs(raw: string): string[] {
  return parseIDs(raw).filter((id) => !isSignalUUID(id));
}

// A short form of an account UUID for a list, never used for a decision.
export function shortUUID(id: string): string {
  return id.length > 13 ? `${id.slice(0, 8)}…${id.slice(-4)}` : id;
}

// A chat that can be put on the approval list: one-to-one only. A Telegram group has a negative number; every Signal chat
// in this version is a direct chat. The server checks again.
export function canApproveFrom(kind: ChatTransportKind, id: string): boolean {
  if (kind === "telegram") return /^[1-9][0-9]*$/.test(id);
  return isSignalUUID(id);
}

// The approval list after the allowlist text changed: a chat that left the allowlist or cannot approve drops off, so the
// form never sends a list the server would refuse.
export function pruneApprovalChats(kind: ChatTransportKind, approval: string[], allowedRaw: string): string[] {
  const allowed = parseIDs(allowedRaw);
  return approval.filter((id) => allowed.includes(id) && canApproveFrom(kind, id));
}

// Adds or removes one chat of the approval list.
export function toggleApprovalChat(approval: string[], id: string, on: boolean): string[] {
  const rest = approval.filter((c) => c !== id);
  return on ? [...rest, id] : rest;
}
