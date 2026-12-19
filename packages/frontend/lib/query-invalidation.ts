import type { QueryClient } from "@tanstack/react-query";

export const CLOUD_SYNC_QUERY_KEYS = [
  ["cloud_accounts"],
  ["assets"],
  ["top-risky-assets"],
  ["topology"],
  ["topology-data"],
  ["findings"],
  ["findings-list"],
  ["live-threat-feed"],
  ["risk-intelligence"],
  ["compliance-summary"],
  ["correlations"],
  ["reports-library"],
] as const;

export function invalidateAllCloudQueries(queryClient: QueryClient) {
  return Promise.all(
    CLOUD_SYNC_QUERY_KEYS.map((queryKey) =>
      queryClient.invalidateQueries({ queryKey: [...queryKey] })
    )
  );
}
