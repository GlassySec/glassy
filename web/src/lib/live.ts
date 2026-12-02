import { useEffect, useState } from "react";
import type { QueryClient } from "@tanstack/react-query";

export type LiveState = "connecting" | "live" | "offline";

/**
 * Subscribe to the server's change stream (`/api/v1/stream`) and refetch
 * whatever is on screen when data changes. EventSource reconnects by itself
 * after errors; the state shows whether updates are flowing.
 */
export function useLiveUpdates(client: QueryClient): LiveState {
  const supported = typeof window !== "undefined" && "EventSource" in window;
  const [state, setState] = useState<LiveState>(supported ? "connecting" : "offline");
  useEffect(() => {
    if (!supported) return;
    const es = new EventSource("/api/v1/stream");
    es.addEventListener("ready", () => setState("live"));
    es.addEventListener("change", () => {
      setState("live");
      void client.invalidateQueries();
    });
    es.onerror = () => setState(es.readyState === EventSource.CLOSED ? "offline" : "connecting");
    return () => es.close();
  }, [client, supported]);
  return state;
}
