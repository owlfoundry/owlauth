import type { ReactNode } from "react";

import { Button, EmptyState, InlineAlert, LoadingState, StatusBadge } from "../../shared/ui";
import { describeError } from "../api/client";

interface RequestState {
  readonly isPending: boolean;
  readonly data: unknown;
  readonly error: unknown;
  readonly refetch: () => Promise<unknown>;
}
export function Resource({
  request,
  children,
}: {
  readonly request: RequestState;
  readonly children: ReactNode;
}) {
  if (request.isPending) return <LoadingState />;
  return (
    <>
      {request.error != null && (
        <InlineAlert
          tone="danger"
          actions={
            <Button
              size="sm"
              onClick={() => {
                void request.refetch();
              }}
            >
              Refresh
            </Button>
          }
        >
          {request.data !== undefined && "Could not refresh. Showing the last loaded data. "}
          {describeError(request.error)}
        </InlineAlert>
      )}
      {(request.error == null || request.data !== undefined) && children}
    </>
  );
}

export function LoadMore({
  page,
}: {
  readonly page: {
    readonly hasNextPage: boolean;
    readonly isFetchingNextPage: boolean;
    readonly fetchNextPage: () => Promise<unknown>;
  };
}) {
  if (!page.hasNextPage) return null;
  return (
    <Button
      className="mt-3"
      busy={page.isFetchingNextPage}
      onClick={() => {
        void page.fetchNextPage();
      }}
    >
      Load more
    </Button>
  );
}

export function NoRows({ label }: { readonly label: string }) {
  return <EmptyState title={`No ${label} to display`} />;
}

export function ResourceStatus({ value }: { readonly value: string }) {
  const tone = ["active", "delivered", "confirmed", "succeeded", "ready"].includes(value)
    ? "success"
    : ["pending", "sending", "verify_only", "deleting"].includes(value)
      ? "warning"
      : ["failed", "compromised", "revoked"].includes(value)
        ? "danger"
        : undefined;
  return <StatusBadge label={value} {...(tone === undefined ? {} : { tone })} />;
}
