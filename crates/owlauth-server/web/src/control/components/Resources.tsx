import { useControlT } from "../i18n";
import type { ComponentProps, ReactNode } from "react";

import { Button, EmptyState, InlineAlert, LoadingState, StatusBadge } from "../../shared/ui";
import { useSharedT } from "../../shared/i18n";
import { controlErrorKey } from "../api/errors";
import type { SharedMessageKey } from "../../shared/i18n";
import type { ControlMessageKey } from "../i18n";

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
  const t = useControlT();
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
              {t("refresh")}
            </Button>
          }
        >
          {request.data !== undefined && t("staleData")}
          {t(controlErrorKey(request.error))}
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
  const t = useControlT();
  if (!page.hasNextPage) return null;
  return (
    <Button
      className="mt-3"
      busy={page.isFetchingNextPage}
      onClick={() => {
        void page.fetchNextPage();
      }}
    >
      {t("loadMore")}
    </Button>
  );
}

export function NoRows({
  label,
  ...props
}: Omit<ComponentProps<typeof EmptyState>, "title"> & { readonly label: string }) {
  const t = useControlT();
  return <EmptyState title={t("noRows", { resource: label })} {...props} />;
}

const commonStatus: Readonly<Partial<Record<string, SharedMessageKey>>> = {
  active: "active",
  disabled: "disabled",
  draft: "draft",
  pending: "pending",
  revoked: "revoked",
  retired: "retired",
  merged: "merged",
  deleting: "deleting",
  delivered: "delivered",
  failed: "failed",
};
const controlStatus: Readonly<Partial<Record<string, ControlMessageKey>>> = {
  sending: "statusSending",
  confirmed: "statusConfirmed",
  succeeded: "statusSucceeded",
  cancelled: "statusCancelled",
  compromised: "statusCompromised",
  verify_only: "statusVerifyOnly",
  ok: "statusOk",
  unavailable: "statusUnavailable",
};

export function ResourceStatus({ value }: { readonly value: string }) {
  const t = useControlT();
  const shared = useSharedT();
  const commonKey = Object.hasOwn(commonStatus, value) ? commonStatus[value] : undefined;
  const controlKey = Object.hasOwn(controlStatus, value) ? controlStatus[value] : undefined;
  const label =
    commonKey !== undefined ? shared(commonKey) : controlKey !== undefined ? t(controlKey) : value;
  const tone = ["active", "delivered", "confirmed", "succeeded", "ok"].includes(value)
    ? "success"
    : ["pending", "sending", "verify_only", "deleting"].includes(value)
      ? "warning"
      : ["failed", "compromised", "revoked", "unavailable"].includes(value)
        ? "danger"
        : undefined;
  return <StatusBadge label={label} {...(tone === undefined ? {} : { tone })} />;
}
