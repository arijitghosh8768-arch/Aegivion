import { describe, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import fs from "fs";
import path from "path";

const mockFetchApi = vi.fn();
vi.mock("@/lib/api-client", () => ({
  fetchApi: (...args: any[]) => mockFetchApi(...args),
}));

import { RecentFindings } from "@/components/dashboard/recent-findings";

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

describe("Dashboard Data Integrity Phase 1", () => {
  it("removes static mock imports from metric-cards and recent-findings", () => {
    const metricsSrc = fs.readFileSync(
      path.resolve(__dirname, "../components/dashboard/metric-cards.tsx"),
      "utf-8"
    );
    const findingsSrc = fs.readFileSync(
      path.resolve(__dirname, "../components/dashboard/recent-findings.tsx"),
      "utf-8"
    );
    expect(metricsSrc).not.toContain("@/lib/data/dashboard");
    expect(findingsSrc).not.toContain("@/lib/data/findings");
  });

  it("renders loading, empty, error, and live findings without mock fallback", async () => {
    mockFetchApi.mockRejectedValueOnce(new Error("Unauthorized"));
    renderWithQuery(<RecentFindings />);
    await waitFor(() => {
      expect(screen.getByText("Failed to load findings.")).toBeDefined();
    });

    mockFetchApi.mockResolvedValueOnce({ items: [] });
    renderWithQuery(<RecentFindings />);
    await waitFor(() => {
      expect(screen.getByText("No open priority findings found.")).toBeDefined();
    });

    mockFetchApi.mockResolvedValueOnce({
      items: [
        {
          id: "f-1",
          title: "Live S3 Finding",
          status: "open",
          severity: "critical",
          cloud_provider: "aws",
          resource_type: "s3_bucket",
          rule_id: "AWS-S3-001",
        },
      ],
    });
    renderWithQuery(<RecentFindings />);
    await waitFor(() => {
      expect(screen.getByText("Live S3 Finding")).toBeDefined();
    });
  });
});
