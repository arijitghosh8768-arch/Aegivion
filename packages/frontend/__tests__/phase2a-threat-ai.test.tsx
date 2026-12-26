import { describe, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import fs from "fs";
import path from "path";

const mockFetchApi = vi.fn();
vi.mock("@/lib/api-client", () => ({
  fetchApi: (...args: any[]) => mockFetchApi(...args),
}));

import { AiSecurityInsights } from "@/components/dashboard/right-panels";

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

describe("Phase 2A Threat Panels and AI Insights", () => {
  it("removes AI_INSIGHT, LIVE_THREATS, and mock answer imports", () => {
    const rightPanelsSrc = fs.readFileSync(
      path.resolve(__dirname, "../components/dashboard/right-panels.tsx"),
      "utf-8"
    );
    const aiPanelSrc = fs.readFileSync(
      path.resolve(__dirname, "../components/dashboard/ai-panel.tsx"),
      "utf-8"
    );
    expect(rightPanelsSrc).not.toContain("@/lib/data/dashboard");
    expect(aiPanelSrc).not.toContain("answer,");
  });

  it("renders error, empty, and live AI brief states without mock fallback", async () => {
    mockFetchApi.mockRejectedValueOnce(new Error("Unauthorized"));
    renderWithQuery(<AiSecurityInsights />);
    await waitFor(() => {
      expect(screen.getByText("Failed to load AI insights.")).toBeDefined();
    });

    mockFetchApi.mockResolvedValueOnce({});
    renderWithQuery(<AiSecurityInsights />);
    await waitFor(() => {
      expect(screen.getByText("No AI insights available yet.")).toBeDefined();
    });

    mockFetchApi.mockResolvedValueOnce({
      executive_summary: "Live AI brief summary.",
      risk_score: 72,
    });
    renderWithQuery(<AiSecurityInsights />);
    await waitFor(() => {
      expect(screen.getByText("Live AI brief summary.")).toBeDefined();
    });
  });
});
