// Stale labelling from the schedule's own cadence (#514, gap 4 of #282). A module of its own, free of `@/` imports so
// `node --test` loads it, and kept out of lib/asm.ts (which every route ships through lib/api.ts) so only the pages
// that label staleness carry the cron evaluator.
import type { ASMSchedule } from "./asm";

// The cadence is the stored cron expression read in the schedule's timezone, evaluated the way the scheduler does
// (asm/cron.go: field rules of ValidateCron, dom/dow "either" when both are restricted, day-of-week 7 is Sunday, a local
// time in the spring gap is no slot, a 400-day bound). No interval constant is used.

interface CronSpec {
  min: Set<number>;
  hour: Set<number>;
  dom: Set<number>;
  month: Set<number>;
  dow: Set<number>;
  domStar: boolean;
  dowStar: boolean;
}

const CRON_FIELDS: [number, number][] = [
  [0, 59],
  [0, 23],
  [1, 31],
  [1, 12],
  [0, 7],
];

const CRON_INT = /^\d+$/;

// parseCronField mirrors validateCronField and parseCronField of asm/cron.go and asm/schedule.go; null when invalid.
function parseCronField(i: number, s: string): { set: Set<number>; star: boolean } | null {
  const [fmin, fmax] = CRON_FIELDS[i];
  const set = new Set<number>();
  for (const item of s.split(",")) {
    if (item === "") return null;
    const slash = item.indexOf("/");
    const rng = slash < 0 ? item : item.slice(0, slash);
    let step = 1;
    if (slash >= 0) {
      const st = item.slice(slash + 1);
      if (!CRON_INT.test(st)) return null;
      step = Number(st);
      if (step < 1 || step > fmax) return null;
    }
    let lo = fmin;
    let hi = fmax;
    if (rng !== "*") {
      const dash = rng.indexOf("-");
      const a = dash < 0 ? rng : rng.slice(0, dash);
      if (!CRON_INT.test(a)) return null;
      lo = Number(a);
      if (lo < fmin || lo > fmax) return null;
      hi = lo;
      if (dash >= 0) {
        const b = rng.slice(dash + 1);
        if (!CRON_INT.test(b)) return null;
        hi = Number(b);
        if (hi < fmin || hi > fmax || hi < lo) return null;
      } else if (slash >= 0) {
        return null; // a step needs a range or *
      }
    }
    for (let v = lo; v <= hi; v += step) set.add(i === 4 && v === 7 ? 0 : v);
  }
  return { set, star: s.startsWith("*") };
}

export function parseCron(expr: string): CronSpec | null {
  const p = expr.trim().split(/\s+/);
  if (p.length !== 5) return null;
  const f = p.map((s, i) => parseCronField(i, s));
  if (f.some((x) => x === null)) return null;
  const [mi, h, dom, mo, dow] = f as { set: Set<number>; star: boolean }[];
  return {
    min: mi.set,
    hour: h.set,
    dom: dom.set,
    month: mo.set,
    dow: dow.set,
    domStar: dom.star,
    dowStar: dow.star,
  };
}

function cronDayMatches(c: CronSpec, y: number, m: number, d: number): boolean {
  if (!c.month.has(m)) return false;
  const dom = c.dom.has(d);
  const dow = c.dow.has(new Date(Date.UTC(y, m - 1, d)).getUTCDay());
  return c.domStar || c.dowStar ? dom && dow : dom || dow;
}

type ZoneParts = { y: number; m: number; d: number; h: number; mi: number };

function zoneFormatter(zone: string): Intl.DateTimeFormat {
  return new Intl.DateTimeFormat("en-US", {
    timeZone: zone,
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
    hourCycle: "h23",
  });
}

function zoneParts(fmt: Intl.DateTimeFormat, ms: number): ZoneParts {
  const parts = fmt.formatToParts(new Date(ms));
  const p = (t: string) => Number(parts.find((x) => x.type === t)?.value ?? "0");
  return { y: p("year"), m: p("month"), d: p("day"), h: p("hour"), mi: p("minute") };
}

// localInstant is the instant of a local wall-clock minute in the zone, or null when that minute does not exist there
// (the spring gap).
function localInstant(fmt: Intl.DateTimeFormat, y: number, m: number, d: number, h: number, mi: number): number | null {
  const wall = Date.UTC(y, m - 1, d, h, mi);
  const offsetAt = (ms: number) => {
    const z = zoneParts(fmt, ms);
    return Date.UTC(z.y, z.m - 1, z.d, z.h, z.mi) - ms;
  };
  let t = wall - offsetAt(wall);
  t = wall - offsetAt(t);
  const z = zoneParts(fmt, t);
  return z.y === y && z.m === m && z.d === d && z.h === h && z.mi === mi ? t : null;
}

const CRON_BOUND_DAYS = 400;

// cronSlot finds the latest slot at or before t (dir -1) or the earliest slot after t (dir +1), within the bound.
function cronSlot(c: CronSpec, fmt: Intl.DateTimeFormat, t: number, dir: -1 | 1): number | null {
  const start = zoneParts(fmt, t);
  const hours = [...c.hour].sort((a, b) => a - b);
  const mins = [...c.min].sort((a, b) => a - b);
  if (dir < 0) {
    hours.reverse();
    mins.reverse();
  }
  for (let off = 0; off <= CRON_BOUND_DAYS; off++) {
    const day = new Date(Date.UTC(start.y, start.m - 1, start.d + dir * off));
    const y = day.getUTCFullYear();
    const m = day.getUTCMonth() + 1;
    const d = day.getUTCDate();
    if (!cronDayMatches(c, y, m, d)) continue;
    for (const h of hours)
      for (const mi of mins) {
        const s = localInstant(fmt, y, m, d, h, mi);
        if (s === null) continue;
        if (dir < 0 ? s <= t : s > t) return s;
      }
  }
  return null;
}

export type StaleState =
  | { state: "unknown"; reason: string }
  | { state: "fresh"; periodMs: number }
  | { state: "stale"; since: string; periodMs: number };

// staleness says whether the last qualifying observation of an item is older than the schedule's cadence. The period
// is the gap between the cron slots that bracket the observation (so a weekday-only schedule gets the gap that applied
// then); the item is stale when its age is strictly greater, and stale since lastSeen + period. Anything that cannot
// be read stays unknown: it is never fresh, stale or removed.
export function staleness(
  lastSeen: string | null | undefined,
  schedule: Pick<ASMSchedule, "cron" | "timezone">,
  now: number,
): StaleState {
  if (!lastSeen) return { state: "unknown", reason: "no observation time" };
  const seen = Date.parse(lastSeen);
  if (!Number.isFinite(seen)) return { state: "unknown", reason: "unreadable observation time" };
  if (seen > now) return { state: "unknown", reason: "observation time in the future" };
  const c = parseCron(schedule.cron ?? "");
  if (!c) return { state: "unknown", reason: "schedule cadence (cron) not readable" };
  const zone = (schedule.timezone ?? "").trim();
  let fmt: Intl.DateTimeFormat;
  try {
    if (zone === "" || zone.toLowerCase() === "local") throw new RangeError("no zone");
    fmt = zoneFormatter(zone);
  } catch {
    return { state: "unknown", reason: "schedule timezone not readable" };
  }
  const prev = cronSlot(c, fmt, seen, -1);
  const next = cronSlot(c, fmt, seen, 1);
  if (prev === null || next === null) return { state: "unknown", reason: "no schedule slot near the observation" };
  const periodMs = next - prev;
  if (now - seen > periodMs) return { state: "stale", since: new Date(seen + periodMs).toISOString(), periodMs };
  return { state: "fresh", periodMs };
}
