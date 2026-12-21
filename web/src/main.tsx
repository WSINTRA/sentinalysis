import "@mantine/charts/styles.css";
import "@mantine/core/styles.css";
import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { ApiError, AuthError, RateLimitError } from "./api/client";
import { LOCK_EVENT } from "./api/keyStore";
import { router } from "./router";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 60_000,
      gcTime: 5 * 60_000,
      retry: (failureCount, error) => {
        if (error instanceof AuthError || error instanceof RateLimitError) return false;
        if (error instanceof ApiError && error.status < 500) return false;
        return failureCount < 2;
      },
      refetchOnWindowFocus: true,
    },
  },
});

window.addEventListener(LOCK_EVENT, () => {
  queryClient.clear();
  if (!router.state.location.pathname.startsWith("/unlock")) {
    router.history.push("/unlock");
  }
});

const root = document.getElementById("root");
if (root === null) throw new Error("root element missing");
createRoot(root).render(
  <StrictMode>
    <MantineProvider defaultColorScheme="auto">
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </MantineProvider>
  </StrictMode>,
);
