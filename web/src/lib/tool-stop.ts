// What a pause or delete found of the processes a task's tools left running, with ARTEX_SANDBOX=off (#940).
// No state confirms a stop: the server's scan is best effort.
export interface ToolStop {
  state: "none_found" | "not_confirmed";
  detail?: string;
}

/** The sentence shown with a pause or delete result; undefined in required mode, where no outcome is reported. */
export function toolStopText(stop?: ToolStop): string | undefined {
  if (!stop) return undefined;
  // Anything but none_found, a state this build does not know included, is shown as not confirmed.
  return stop.state === "none_found"
    ? "tool processes: none found (best effort, not a confirmation)"
    : "tool processes may still be running: the stop is NOT confirmed";
}

/** True when the outcome must be shown as a warning. */
export function toolStopWarns(stop?: ToolStop): boolean {
  return stop !== undefined && stop.state !== "none_found";
}

/**
 * The toast of a result that carries this outcome. A result with an outcome is never shown as a success: none_found is
 * neutral, anything else a warning. "success" is only for a result that reports no outcome at all.
 */
export function toolStopTone(stop?: ToolStop): "success" | "info" | "warning" {
  if (!stop) return "success";
  return toolStopWarns(stop) ? "warning" : "info";
}
