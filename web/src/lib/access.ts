// Role-aware access helpers. Pure functions (no React, no path aliases) so node --test can import them.
// The role comes ONLY from GET /api/auth/me; hiding menu entries is cosmetics, the server's 403 is the control.

export type Role = "admin" | "analyst";

export interface RoleGated {
  roles?: ReadonlyArray<Role>;
}

// filterByRole keeps the entries a role may see. It FAILS CLOSED: while the role is unknown (null, not loaded yet or
// a value this build does not know) only entries without a roles list (the Functions group) are returned.
export function filterByRole<T extends RoleGated>(entries: readonly T[], role: Role | null | undefined | string): T[] {
  const known = role === "admin" || role === "analyst" ? role : null;
  return entries.filter((e) => !e.roles || (known !== null && e.roles.includes(known)));
}

// filterNavGroups filters the groups, then the items of each group; a group with no item left is dropped.
export function filterNavGroups<I extends RoleGated, G extends RoleGated & { items: readonly I[] }>(
  groups: readonly G[],
  role: Role | null | undefined | string,
): Array<G & { items: I[] }> {
  const out: Array<G & { items: I[] }> = [];
  for (const g of filterByRole(groups, role)) {
    const items = filterByRole(g.items, role);
    if (items.length > 0) out.push({ ...g, items });
  }
  return out;
}

// isSystemPath says whether a pathname is under /system (trailing slash and case tolerated; static export adds one).
export function isSystemPath(pathname: string): boolean {
  let p = pathname;
  try {
    p = decodeURIComponent(pathname);
  } catch {
    // keep the raw path
  }
  p = p.replace(/\/+/g, "/").replace(/\/+$/, "").toLowerCase();
  return p === "/system" || p.startsWith("/system/");
}

// canViewPath: the System pages need the administrator role; an unknown role is refused too (fail closed).
export function canViewPath(pathname: string, role: Role | null | undefined | string): boolean {
  return !isSystemPath(pathname) || role === "admin";
}

export type HttpFailure = "unauthorized" | "forbidden_role" | "password_change_required" | "other";

// classifyHttpFailure maps a failed response to what the client does about it. 401 is a lost session (log out);
// 403 forbidden_role is an admin-only action (no logout); 403 password_change_required opens the change-password dialog.
export function classifyHttpFailure(status: number, body: unknown): HttpFailure {
  if (status === 401) return "unauthorized";
  if (status === 403 && body && typeof body === "object") {
    const code = (body as { code?: unknown }).code;
    if (code === "forbidden_role") return "forbidden_role";
    if (code === "password_change_required") return "password_change_required";
  }
  return "other";
}

// loginPayload is the body of POST /auth/login: the user name as typed (trimmed), the password untouched.
export function loginPayload(username: string, password: string): { username: string; password: string } {
  return { username: username.trim(), password };
}

// approvalNeedsAdmin: an approval whose content the server withheld (platform tools, for an analyst).
export function approvalNeedsAdmin(
  item: { redacted?: boolean } | null | undefined,
  role: string | null | undefined,
): boolean {
  return Boolean(item?.redacted) && role !== "admin";
}
