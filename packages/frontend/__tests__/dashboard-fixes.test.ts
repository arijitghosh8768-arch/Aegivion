import test from "node:test";
import assert from "node:assert/strict";
import { computeSecurityPosture } from "../lib/security-posture.ts";

test("sidebar posture never shows 100 or Excellent when loading", () => {
  const res = computeSecurityPosture({
    isLoading: true,
    hasError: false,
    accounts: [],
    assets: [],
    findings: [],
  });
  assert.equal(res.state, "loading");
  assert.equal(res.score, null);
  assert.notEqual(res.label, "Excellent");
});

test("sidebar posture shows unavailable on API failure", () => {
  const res = computeSecurityPosture({
    isLoading: false,
    hasError: true,
    accounts: [],
    assets: [],
    findings: [],
  });
  assert.equal(res.state, "unavailable");
  assert.equal(res.score, null);
  assert.equal(res.label, "Unavailable");
});

test("sidebar posture never shows 100 or Excellent for unconfigured or unassessed environments", () => {
  const noAccounts = computeSecurityPosture({
    isLoading: false,
    hasError: false,
    accounts: [],
    assets: [],
    findings: [],
  });
  assert.equal(noAccounts.state, "unconfigured");
  assert.equal(noAccounts.score, null);
  assert.equal(noAccounts.label, "Unconfigured");

  const unscannedAccount = computeSecurityPosture({
    isLoading: false,
    hasError: false,
    accounts: [{ id: "acc-1", last_sync_at: null, last_success_at: null }],
    assets: [],
    findings: [],
  });
  assert.equal(unscannedAccount.state, "unconfigured");
  assert.equal(unscannedAccount.score, null);
  assert.equal(unscannedAccount.label, "Not Assessed");

  const failedOnlyScan = computeSecurityPosture({
    isLoading: false,
    hasError: false,
    accounts: [{ id: "acc-1", last_sync_at: "2026-12-20T14:27:26Z", last_success_at: null }],
    assets: [],
    findings: [],
  });
  assert.equal(failedOnlyScan.state, "unconfigured");
  assert.equal(failedOnlyScan.score, null);
  assert.equal(failedOnlyScan.label, "Not Assessed");
});

test("sidebar posture computes transparent score from severity and assessment coverage", () => {
  const assessedSingle = computeSecurityPosture({
    isLoading: false,
    hasError: false,
    accounts: [{ id: "acc-1", last_success_at: "2026-12-20T14:27:26Z" }],
    assets: [{ account_id: "acc-1" }],
    findings: [{ severity: "high", status: "open" }],
  });
  assert.equal(assessedSingle.state, "assessed");
  assert.equal(assessedSingle.score, 88);
  assert.equal(assessedSingle.label, "Moderate");
  assert.equal(assessedSingle.coveragePercent, 100);

  const partialCoverage = computeSecurityPosture({
    isLoading: false,
    hasError: false,
    accounts: [
      { id: "acc-1", last_success_at: "2026-12-20T14:27:26Z" },
      { id: "acc-2", last_success_at: null },
    ],
    assets: [{ account_id: "acc-1" }],
    findings: [
      { severity: "critical", status: "open" },
      { severity: "high", status: "open" },
    ],
  });
  assert.equal(partialCoverage.state, "assessed");
  assert.equal(partialCoverage.score, 34);
  assert.equal(partialCoverage.label, "Critical");
  assert.equal(partialCoverage.coveragePercent, 50);
});
