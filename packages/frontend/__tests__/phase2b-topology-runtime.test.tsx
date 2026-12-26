import { describe, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const mockFetchApi = vi.fn();
vi.mock("@/lib/api-client", () => ({
  fetchApi: (...args: any[]) => mockFetchApi(...args),
  getApiBaseUrl: () => "http://localhost:8000/api",
}));

import { ConnectedCloudsSidebar } from "@/components/topology/topology-panels";

function renderWithQuery(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

describe("Phase 2B Topology Panels Runtime", () => {
  it("renders loading, error, and empty states for cloud accounts without mock fallback", async () => {
    mockFetchApi.mockRejectedValue(new Error("Unauthorized"));
    renderWithQuery(<ConnectedCloudsSidebar connected={[]} onConnect={() => {}} />);
    expect(screen.getByText("Loading connected clouds...")).toBeDefined();
    await waitFor(() => {
      expect(screen.getByText("Failed to load connected clouds.")).toBeDefined();
    });

    mockFetchApi.mockResolvedValue({ data: [], findings: [], nodes: [] });
    renderWithQuery(<ConnectedCloudsSidebar connected={[]} onConnect={() => {}} />);
    await waitFor(() => {
      expect(screen.getByText("No cloud accounts connected.")).toBeDefined();
    });
  });
});
