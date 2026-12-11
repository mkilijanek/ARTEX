// Pure helpers of the automatic detection trigger card (issue #92). Kept free of `@/` alias imports so
// `node --test` can load this file directly. The server (PUT /api/settings) refuses a concurrency outside 1 to 4
// and otherwise falls back to 1 when it reads a stored value outside that range.

export const DETECTION_AUTO_MAX_MIN = 1;
export const DETECTION_AUTO_MAX_LIMIT = 4;
// Cap of automatic attempts per finding in retry mode (the server numbers them 1 to 3) and the wait before the next
// attempt after a failure. Both are fixed in the server (detectionAutoRetryMax, detectionAutoRetryDelay).
export const DETECTION_AUTO_ATTEMPT_CAP = 3;
export const DETECTION_AUTO_RETRY_DELAY_MINUTES = 15;

// parseAutoMax returns the concurrency as an integer in 1 to 4, or null when the text is not one.
export function parseAutoMax(text: string): number | null {
  const t = text.trim();
  if (!/^\d+$/.test(t)) return null;
  const n = Number(t);
  return n >= DETECTION_AUTO_MAX_MIN && n <= DETECTION_AUTO_MAX_LIMIT ? n : null;
}

export interface DetectionAutoFlags {
  detection_auto?: boolean;
  detection_auto_after_retest?: boolean;
  detection_auto_retry?: boolean;
}

export type DetectionAutoMode = "off" | "creation" | "after_retest";

// autoMode is the trigger that is in force: with both switches on, only after-retest applies.
export function autoMode(s: DetectionAutoFlags): DetectionAutoMode {
  if (s.detection_auto_after_retest) return "after_retest";
  if (s.detection_auto) return "creation";
  return "off";
}

// autoModeNote says which trigger is in force, and when the retry switch has nothing to act on.
export function autoModeNote(s: DetectionAutoFlags): string {
  const mode = autoMode(s);
  const both = !!s.detection_auto && !!s.detection_auto_after_retest;
  let note: string;
  if (mode === "after_retest") {
    note = both
      ? "Both are on: only the after-retest trigger applies, new findings do not start a run on their own."
      : "A run starts when a retest of the finding completes with the verdict reproduced.";
  } else if (mode === "creation") {
    note = "A run starts for each new finding.";
  } else {
    note = "Automatic runs are off.";
  }
  if (s.detection_auto_retry && mode === "off") note += " Retry has no effect while both triggers are off.";
  return note;
}

// autoAttemptLabel is the "attempt n of 3" text of an automatic run; "" for a manual run or no attempt number.
export function autoAttemptLabel(run: { trigger_kind: string; auto_attempt?: number | null }): string {
  if (run.trigger_kind !== "auto") return "";
  const n = run.auto_attempt ?? 0;
  if (!Number.isInteger(n) || n < 1) return "";
  return `attempt ${n} of ${DETECTION_AUTO_ATTEMPT_CAP}`;
}
