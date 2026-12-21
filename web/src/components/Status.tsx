import { Alert, Center, Loader } from "@mantine/core";
import type { ReactNode } from "react";
import { ApiError, AuthError, RateLimitError } from "../api/client";
import type { ReadPermission } from "../api/types";
import { useStatus } from "../hooks/queries";

export function PageLoader() {
  return (
    <Center py="xl">
      <Loader />
    </Center>
  );
}

/** A human-readable message for any failed query. */
export function errorText(error: unknown): string {
  if (error instanceof RateLimitError) return "Too many requests. Wait a minute, then retry.";
  if (error instanceof AuthError) return "The key was rejected. Unlock again.";
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return String(error);
}

export function PageError({ error }: { error: unknown }) {
  return (
    <Alert color="red" title="Request failed">
      {errorText(error)}
    </Alert>
  );
}

/** Renders its children only when the key carries `permission`. */
export function RequirePermission({
  permission,
  children,
}: {
  permission: ReadPermission;
  children: ReactNode;
}) {
  const status = useStatus();
  if (status.isPending) return <PageLoader />;
  if (status.isError) return <PageError error={status.error} />;
  if (!status.data.permissions.includes(permission)) {
    return (
      <Alert color="yellow" title="Not available for this key">
        This key does not carry the {permission} permission.
      </Alert>
    );
  }
  return <>{children}</>;
}
