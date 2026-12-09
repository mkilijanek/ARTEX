import {
  approvalNeedsAdmin,
  canViewPath,
  classifyHttpFailure,
  filterNavGroups,
  isSystemPath,
  loginPayload,
} from "./access.ts";
import assert from "node:assert/strict";
import test from "node:test";

const groups = [
  { id: 1, label: "Functions", items: [{ id: "tasks" }, { id: "x", roles: ["admin"] }] },
  { id: 2, label: "System", roles: ["admin"], items: [{ id: "llm" }, { id: "users" }] },
];

test("an analyst sees Functions only, without admin-only items", () => {
  const out = filterNavGroups(groups, "analyst");
  assert.deepEqual(
    out.map((g) => g.label),
    ["Functions"],
  );
  assert.deepEqual(
    out[0].items.map((i) => i.id),
    ["tasks"],
  );
});

test("the administrator sees every group and item", () => {
  const out = filterNavGroups(groups, "admin");
  assert.deepEqual(
    out.map((g) => g.label),
    ["Functions", "System"],
  );
  assert.equal(out[0].items.length, 2);
});

test("an unknown role fails closed: no System group, no admin item", () => {
  for (const role of [null, undefined, "", "operator", "ADMIN"]) {
    const out = filterNavGroups(groups, role);
    assert.deepEqual(
      out.map((g) => g.label),
      ["Functions"],
      String(role),
    );
    assert.deepEqual(
      out[0].items.map((i) => i.id),
      ["tasks"],
      String(role),
    );
  }
});

test("System paths need the administrator role, in every spelling", () => {
  for (const p of [
    "/system",
    "/system/",
    "/system/users",
    "/system/users/",
    "/SYSTEM/llm",
    "//system//llm",
    "/%73ystem/llm",
  ]) {
    assert.equal(isSystemPath(p), true, p);
    assert.equal(canViewPath(p, "analyst"), false, p);
    assert.equal(canViewPath(p, null), false, p);
    assert.equal(canViewPath(p, "admin"), true, p);
  }
  for (const p of ["/function/tasks", "/dashboard", "/systematic", "/function/system"]) {
    assert.equal(canViewPath(p, "analyst"), true, p);
  }
});

test("401 logs out, 403 forbidden_role does not, password_change_required is its own case", () => {
  assert.equal(classifyHttpFailure(401, {}), "unauthorized");
  assert.equal(classifyHttpFailure(401, { code: "forbidden_role" }), "unauthorized");
  assert.equal(classifyHttpFailure(403, { code: "forbidden_role" }), "forbidden_role");
  assert.equal(classifyHttpFailure(403, { code: "password_change_required" }), "password_change_required");
  assert.equal(classifyHttpFailure(403, { error: "Password is already set" }), "other");
  assert.equal(classifyHttpFailure(403, null), "other");
  assert.equal(classifyHttpFailure(500, { code: "forbidden_role" }), "other");
});

test("the login payload sends the typed user name, not a constant", () => {
  assert.deepEqual(loginPayload("  alice ", " pw "), { username: "alice", password: " pw " });
});

test("a redacted approval needs the administrator", () => {
  assert.equal(approvalNeedsAdmin({ redacted: true }, "analyst"), true);
  assert.equal(approvalNeedsAdmin({ redacted: true }, null), true);
  assert.equal(approvalNeedsAdmin({ redacted: true }, "admin"), false);
  assert.equal(approvalNeedsAdmin({}, "analyst"), false);
});
