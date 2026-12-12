// A deterministic in-test fake of the few backend endpoints the findings and traffic pages call, served from the #302
// fixtures via page.route. It exists only in test code: the UI is unchanged. It answers like a server would (server-side
// paging, filtering and search), so the numbers measure the client and the transfer of ONE page, not a database.
// Nothing here talks to a real service; every host is a synthetic `.invalid` name.
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };

export function installFakeApi(page, ds, counters) {
  const findingRows = ds.findings.map((f) => ({
    ...f,
    finding_id: f.id,
    ticket_id: "",
    assignee: null,
    traffic_count: 0,
    task_id: "",
  }));
  const stats = {
    total: ds.findings.length,
    pending: ds.findings.length,
    ...Object.fromEntries(
      ["critical", "high", "medium", "low"].map((s) => [s, ds.findings.filter((f) => f.severity === s).length]),
    ),
    vulnclasses: [...new Set(ds.findings.map((f) => f.vulnclass))].sort(),
    tasks: [],
  };
  const hostCounts = new Map();
  for (const t of ds.traffic) hostCounts.set(t.host, (hostCounts.get(t.host) ?? 0) + 1);

  return page.route("**/api/**", (route) => {
    counters.apiCalls += 1;
    const u = new URL(route.request().url());
    const path = u.pathname.replace(/^\/api/, "");
    const q = u.searchParams;
    if (path === "/auth/me")
      return route.fulfill({
        json: { id: 1, username: "bench", display_name: "Bench", role: "admin", must_change_password: false },
      });
    if (path === "/detection/status") return route.fulfill({ json: { mode: "off" } });
    if (path === "/exploration/findings/retests/active") return route.fulfill({ json: { retests: [] } });
    if (path === "/exploration/findings/stats") return route.fulfill({ json: stats });
    if (path === "/exploration/findings") {
      let rows = findingRows;
      const sev = q.get("severity");
      const needle = (q.get("q") ?? "").toLowerCase();
      if (sev) rows = rows.filter((f) => f.severity === sev);
      if (needle)
        rows = rows.filter(
          (f) =>
            f.id.toLowerCase().includes(needle) ||
            f.summary.toLowerCase().includes(needle) ||
            f.name.toLowerCase().includes(needle),
        );
      if (q.get("sort") === "severity")
        rows = [...rows].sort(
          (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.id.localeCompare(b.id),
        );
      const limit = Number(q.get("limit") ?? 20);
      const pageNo = Number(q.get("page") ?? 1);
      return route.fulfill({
        json: {
          items: rows.slice((pageNo - 1) * limit, pageNo * limit),
          total: rows.length,
          page: pageNo,
          page_size: limit,
        },
      });
    }
    if (path === "/traffic") {
      let rows = ds.traffic;
      const host = q.get("host");
      const method = q.get("method");
      if (host) rows = rows.filter((t) => t.host === host);
      if (method) rows = rows.filter((t) => t.method === method);
      const size = Number(q.get("size") ?? 100);
      const pageNo = Number(q.get("page") ?? 0);
      return route.fulfill({
        json: {
          enabled: true,
          count: ds.traffic.length,
          total: rows.length,
          page: pageNo,
          size,
          exchanges: [...rows].reverse().slice(pageNo * size, (pageNo + 1) * size),
        },
      });
    }
    if (path === "/traffic/hosts")
      return route.fulfill({ json: [...hostCounts].map(([host, count]) => ({ host, count })).slice(0, 50) });
    if (path === "/intercept/pending") return route.fulfill({ json: [] });
    if (path === "/health") return route.fulfill({ json: { status: "ok" } });
    // Unknown endpoint: an empty object, and remember it so a surprise shows up in the run output instead of silently.
    counters.unknown.add(`${route.request().method()} ${path}`);
    return route.fulfill({ json: {} });
  });
}
