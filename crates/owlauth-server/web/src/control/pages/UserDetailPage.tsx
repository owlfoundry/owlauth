import { useControlT } from "../i18n";
import { useState } from "react";
import { Link } from "react-router";

import { Button, CopyValue, InlineAlert, PageHeader, Timestamp } from "../../shared/ui";
import { IdempotencyAttempt, read, write } from "../api/client";
import { userParams, userPath } from "../api/paths";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { projectUrl } from "../app/routes";
import { useRouteId } from "../app/useRouteIds";
import { DecisionDialog } from "../components/Command";
import { Resource, ResourceStatus } from "../components/Resources";
import { useRouteTabs } from "../components/RouteTabs";
import { IdentityMutations } from "../features/users/IdentityMutations";
import { UserEmail } from "../features/users/UserEmail";
import { UserIdentities, UserSessions } from "../features/users/UserRecords";

const tabs = [
  { id: "identities", label: "identities" },
  { id: "sessions", label: "sessions" },
  { id: "identity-mutations", label: "identityMutationTab" },
] as const;
export function UserDetailPage() {
  const t = useControlT();
  const projectId = useRouteId("projectId");
  const userId = useRouteId("userId");
  const { api, queries, system } = useUnlocked();
  const [change, setChange] = useState(false);
  const params = userParams(projectId, userId);
  const result = useRead(keys.resource(projectId, "user", userId), (client, signal) =>
    read(client.GET(userPath, { params, signal })),
  );
  const user = result.data;
  const { active, bar } = useRouteTabs(
    tabs.filter(
      ({ id }) => id !== "identity-mutations" || system.capabilities.includes("identity_mutation"),
    ),
    "identities",
  );
  return (
    <>
      <PageHeader
        eyebrow={t("directory")}
        title={t("userDetails")}
        status={user && <ResourceStatus value={user.status} />}
        description={
          user && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <CopyValue value={user.id} label={t("copyUserId")} />
              {user.email != null && <UserEmail email={user.email} />}
              <span className="inline-flex flex-wrap items-center gap-1.5 text-xs">
                {t("created")}
                <Timestamp value={user.created_at} />
              </span>
            </div>
          )
        }
        actions={
          user &&
          user.status !== "merged" && (
            <Button
              onClick={() => {
                setChange(true);
              }}
            >
              {user.status === "active" ? t("disableUser") : t("enableUser")}
            </Button>
          )
        }
      />
      <Resource request={result}>
        {user && (
          <>
            {user.status === "merged" && user.merged_into_user_id && (
              <InlineAlert
                tone="info"
                actions={
                  <Link
                    to={`${projectUrl(projectId)}/users/${encodeURIComponent(user.merged_into_user_id)}`}
                    className="font-semibold underline underline-offset-4"
                  >
                    {t("openSurvivingUser")}
                  </Link>
                }
              >
                {t("mergedUserHelp")}
              </InlineAlert>
            )}
            {bar}
            {active === "identities" && <UserIdentities projectId={projectId} userId={userId} />}
            {active === "sessions" && <UserSessions projectId={projectId} userId={userId} />}
            {active === "identity-mutations" && (
              <IdentityMutations projectId={projectId} userId={userId} />
            )}
            {change && (
              <DecisionDialog
                decision={{
                  title: user.status === "active" ? "disableUserQuestion" : "enableUserQuestion",
                  label: user.status === "active" ? "disableUser" : "enableUser",
                  action: async () => {
                    await write(
                      api.POST(
                        user.status === "active" ? `${userPath}/disable` : `${userPath}/enable`,
                        {
                          params,
                          headers: new IdempotencyAttempt().headers,
                          body: { expected_revision: user.revision },
                        },
                      ),
                    );
                    await queries.invalidateQueries({ queryKey: keys.project(projectId) });
                  },
                }}
                onClose={() => {
                  setChange(false);
                }}
              />
            )}
          </>
        )}
      </Resource>
    </>
  );
}
