import { useQuery } from "@tanstack/react-query";

import { fetchApprovals, type ApprovalRequest } from "@/lib/api";

/**
 * Approval requests waiting for the person at this computer (local mode
 * only: the team server has its own queue). Shares the Approvals page's
 * query, so the two never fetch twice. Empty while loading, on errors and
 * when disabled.
 *
 * Found in a hands-on test: a request sat unseen because nothing outside
 * the Approvals page said one was waiting.
 */
export function usePendingApprovals(enabled: boolean): ApprovalRequest[] {
  const q = useQuery({
    queryKey: ["approvals"],
    queryFn: fetchApprovals,
    refetchInterval: 3000,
    enabled,
    retry: false,
  });
  return enabled ? (q.data?.approvals ?? []) : [];
}

/** The tab title while requests wait (`(2) helmlock`), visible from other tabs. */
export function titleWith(base: string, waiting: number): string {
  return waiting > 0 ? `(${waiting}) ${base}` : base;
}
