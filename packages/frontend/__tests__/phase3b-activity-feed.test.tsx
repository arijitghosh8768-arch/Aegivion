import { describe, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import fs from "fs";
import path from "path";

const mockFetchApi = vi.fn();
vi.mock("@/lib/api-client", () => ({
  fetchApi: (...args: any[]) => mockFetchApi(...args),
}));

import { ActivityFeed } from "@/components/dashboard/activity-feed";

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

describe("Phase 3B Activity Feed", () => {
  it("removes ACTIVITY_FEED mock import", () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, "../components/dashboard/activity-feed.tsx"),
      "utf-8"
    );
    expect(src).not.toContain("@/lib/data/notifications");
    expect(src).not.toContain("ACTIVITY_FEED");
  });

  it("renders loading, error, empty, and live event states without mock fallback", async () => {
    mockFetchApi.mockRejectedValueOnce(new Error("Unauthorized"));
    renderWithQuery(<ActivityFeed />);
    expect(screen.getByText("Loading activity...")).toBeDefined();
    await waitFor(() => {
      expect(screen.getByText("Failed to load activity.")).toBeDefined();
    });

    mockFetchApi.mockResolvedValueOnce({ events: [] });
    renderWithQuery(<ActivityFeed />);
    await waitFor(() => {
      expect(screen.getByText("No recent security events.")).toBeDefined();
    });

    mockFetchApi.mockResolvedValueOnce({
      events: [
        {
          id: "ev-1",
          event_type: "IAM_POLICY_CHANGED",
          source: "cloudtrail",
          severity: "high",
          timestamp: "2026-12-26T12:00:00Z",
        },
      ],
    });
    renderWithQuery(<ActivityFeed />);
    await waitFor(() => {
      expect(screen.getByText("IAM_POLICY_CHANGED")).toBeDefined();
    });
  });
});
