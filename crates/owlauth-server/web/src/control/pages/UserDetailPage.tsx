import { useState } from "react";

import { Button, CopyValue, PageHeader, Timestamp } from "../../shared/ui";
import { IdempotencyAttempt, read, write } from "../api/client";
import { userParams, userPath } from "../api/paths";
import { keys, useRead } from "../api/queries";
import { useUnlocked } from "../app/ControlSessionProvider";
import { useRouteId } from "../app/useRouteIds";
import { DecisionDialog } from "../components/Command";
import { Resource, ResourceStatus } from "../components/Resources";
import { useRouteTabs } from "../components/RouteTabs";
import { IdentityMutations } from "../features/users/IdentityMutations";
import { UserIdentities, UserSessions } from "../features/users/UserRecords";

const tabs = [
  { id: "identities", label: "Identities" },
  { id: "sessions", label: "Sessions" },
  { id: "identity-mutations", label: "Identity Mutations" },
] as const;
export function UserDetailPage() {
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
        eyebrow="Directory"
        title="User details"
        status={user && <ResourceStatus value={user.status} />}
        description={
          user && (
            <>
              <CopyValue value={user.id} label="Copy user ID" />{" "}
              <span className="text-xs">
                Created <Timestamp value={user.created_at} />
              </span>
            </>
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
              {user.status === "active" ? "Disable user" : "Enable user"}
            </Button>
          )
        }
      />
      <Resource request={result}>
        {user && (
          <>
            {bar}
            {active === "identities" && <UserIdentities projectId={projectId} userId={userId} />}
            {active === "sessions" && <UserSessions projectId={projectId} userId={userId} />}
            {active === "identity-mutations" && (
              <IdentityMutations projectId={projectId} userId={userId} />
            )}
            {change && (
              <DecisionDialog
                decision={{
                  title: user.status === "active" ? "Disable this user?" : "Enable this user?",
                  label: user.status === "active" ? "Disable user" : "Enable user",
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
