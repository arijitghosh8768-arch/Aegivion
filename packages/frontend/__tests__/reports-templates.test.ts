import test from "node:test";
import assert from "node:assert/strict";
import { REPORT_TEMPLATES } from "../lib/data/reports.ts";

test("report templates map to valid backend report types without unsupported threat intel claims", () => {
  const validTypes = new Set(["EXECUTIVE", "TECHNICAL", "COMPLIANCE"]);
  assert.equal(REPORT_TEMPLATES.length, 4);

  for (const tpl of REPORT_TEMPLATES) {
    assert.ok(validTypes.has(tpl.reportType), `Unexpected reportType ${tpl.reportType}`);
  }

  const brief = REPORT_TEMPLATES.find((t) => t.id === "rt-4");
  assert.ok(brief);
  assert.match(brief.description.toLowerCase(), /external threat intelligence feeds are not connected/);
});
