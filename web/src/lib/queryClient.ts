import { QueryClient } from "@tanstack/react-query";

import { NotFound, SignInRequired } from "@/lib/api";

export function makeQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // Local server: fast, and auth/404 errors won't fix themselves.
        retry: (count, err) => !(err instanceof SignInRequired || err instanceof NotFound) && count < 2,
        refetchOnWindowFocus: false,
        staleTime: 10_000,
      },
    },
  });
}
