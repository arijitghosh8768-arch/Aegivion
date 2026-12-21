import test from "node:test";
import assert from "node:assert/strict";
import { canAccessNavItem } from "../lib/nav-permissions.ts";

test("Automation nav item is hidden for roles without manage_automation and visible for admins", () => {
  assert.equal(canAccessNavItem("/automation", "viewer"), false);
  assert.equal(canAccessNavItem("/automation", "auditor"), false);
  assert.equal(canAccessNavItem("/automation", "member"), false);
  assert.equal(canAccessNavItem("/automation", "analyst"), false);
  assert.equal(canAccessNavItem("/automation", "Security Analyst"), false);

  assert.equal(canAccessNavItem("/automation", "Organization Admin"), true);
  assert.equal(canAccessNavItem("/automation", "admin"), true);
  assert.equal(canAccessNavItem("/automation", "Super Admin"), true);

  // Unrelated nav items remain accessible
  assert.equal(canAccessNavItem("/reports", "viewer"), true);
  assert.equal(canAccessNavItem("/findings", "viewer"), true);
});
