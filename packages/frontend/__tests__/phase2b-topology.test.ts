import { describe, it, expect } from "vitest";
import fs from "fs";
import path from "path";

describe("Phase 2B Topology Panels", () => {
  it("does not import mock CLOUD_ACCOUNTS, TOPOLOGY_PROVIDERS, FINDINGS, or topology-activity", () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, "../components/topology/topology-panels.tsx"),
      "utf-8"
    );
    expect(src).not.toContain("CLOUD_ACCOUNTS");
    expect(src).not.toContain("TOPOLOGY_PROVIDERS");
    expect(src).not.toContain("@/lib/data/topology-activity");
    expect(src).not.toContain("@/lib/data/findings");
  });
});
