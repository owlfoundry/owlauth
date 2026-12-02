import { IdempotencyAttempt, read, write } from "../../api/client";
import type { ControlApi, Schema } from "../../api/client";
import { deploymentSmtpPath, projectParams, projectSmtpPath } from "../../api/paths";
import { keys } from "../../api/queries";

export type SmtpConfiguration = Schema<"SmtpConfiguration">;
export type SmtpInput = Schema<"SmtpConfigUpdate">;
export const smtpKey = (projectId?: string) =>
  projectId === undefined ? keys.deployment("smtp") : keys.resource(projectId, "smtp");
const deployments = `${deploymentSmtpPath}/{config_id}` as const;
const projects = `${projectSmtpPath}/{config_id}` as const;
export function smtpApi(api: ControlApi, projectId?: string) {
  function path(configId: string) {
    return { path: { config_id: configId } };
  }
  function projectPath(id: string, configId: string) {
    return { path: { project_id: id, config_id: configId } };
  }
  return {
    list(signal: AbortSignal, query: { cursor?: string; limit: number }) {
      return projectId === undefined
        ? read(api.GET(deploymentSmtpPath, { signal, params: { query } }))
        : read(
            api.GET(projectSmtpPath, { signal, params: { ...projectParams(projectId), query } }),
          );
    },
    get(id: string, signal: AbortSignal) {
      return projectId === undefined
        ? read(api.GET(deployments, { signal, params: path(id) }))
        : read(api.GET(projects, { signal, params: projectPath(projectId, id) }));
    },
    save(body: SmtpInput, attempt: IdempotencyAttempt, id?: string) {
      if (id !== undefined) {
        return projectId === undefined
          ? write(api.PATCH(deployments, { params: path(id), body }))
          : write(api.PATCH(projects, { params: projectPath(projectId, id), body }));
      }
      return projectId === undefined
        ? write(api.POST(deploymentSmtpPath, { body, headers: attempt.headers }))
        : write(
            api.POST(projectSmtpPath, {
              params: projectParams(projectId),
              body,
              headers: attempt.headers,
            }),
          );
    },
    remove(config: SmtpConfiguration) {
      const body = { expected_revision: config.revision };
      return projectId === undefined
        ? write(api.DELETE(deployments, { params: path(config.id), body }))
        : write(api.DELETE(projects, { params: projectPath(projectId, config.id), body }));
    },
    change(config: SmtpConfiguration, action: "activate" | "disable") {
      const body = { expected_revision: config.revision };
      const headers = new IdempotencyAttempt().headers;
      return projectId === undefined
        ? write(api.POST(`${deployments}/${action}`, { params: path(config.id), body, headers }))
        : write(
            api.POST(`${projects}/${action}`, {
              params: projectPath(projectId, config.id),
              body,
              headers,
            }),
          );
    },
    test(config: SmtpConfiguration, recipient: string) {
      const body = { expected_revision: config.revision, recipient };
      return projectId === undefined
        ? read(api.POST(`${deployments}/test`, { params: path(config.id), body }))
        : read(api.POST(`${projects}/test`, { params: projectPath(projectId, config.id), body }));
    },
  };
}
