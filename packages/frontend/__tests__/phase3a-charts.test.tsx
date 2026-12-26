import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import fs from "fs";
import path from "path";

import {
  RiskTrendChart,
  ThreatTimelineChart,
  ComplianceTrendChart,
  AssetGrowthChart,
} from "@/components/dashboard/charts";

describe("Phase 3A Risk Charts", () => {
  it("removes mock compliance and provider chart imports", () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, "../components/dashboard/charts.tsx"),
      "utf-8"
    );
    expect(src).not.toContain("@/lib/data/compliance");
    expect(src).not.toContain("@/lib/data/providers");
  });

  it("renders honest unavailable states instead of fabricated historical data", () => {
    render(
      <>
        <RiskTrendChart />
        <ThreatTimelineChart />
        <ComplianceTrendChart />
        <AssetGrowthChart />
      </>
    );
    expect(screen.getByText("Historical risk trend data unavailable.")).toBeDefined();
    expect(screen.getByText("Historical threat timeline data unavailable.")).toBeDefined();
    expect(screen.getByText("Historical compliance trend data unavailable.")).toBeDefined();
    expect(screen.getByText("Historical asset growth data unavailable.")).toBeDefined();
  });
});
