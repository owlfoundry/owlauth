export const projectsPath = "/v1/projects";
export const projectPath = `${projectsPath}/{project_id}` as const;
export const applicationsPath = `${projectPath}/applications` as const;
export const applicationPath = `${applicationsPath}/{application_id}` as const;
export const endpointsPath = `${applicationPath}/webhook-endpoints` as const;
export const endpointPath = `${endpointsPath}/{endpoint_id}` as const;
export const deliveriesPath = `${endpointPath}/deliveries` as const;
export const deliveryPath = `${deliveriesPath}/{delivery_id}` as const;
export const eventsPath = `${applicationPath}/webhook-events` as const;
export const eventPath = `${eventsPath}/{event_id}` as const;
export const providersPath = `${projectPath}/providers` as const;
export const providerPath = `${providersPath}/{provider_id}` as const;
export const usersPath = `${projectPath}/users` as const;
export const userPath = `${usersPath}/{user_id}` as const;
export const intentsPath = `${projectPath}/identity-mutation-intents` as const;
export const intentPath = `${intentsPath}/{intent_id}` as const;
export const serverKeysPath = `${projectPath}/server-keys` as const;
export const serverKeyPath = `${serverKeysPath}/{key_id}` as const;
export const signingPath = `${projectPath}/signing-keys` as const;
export const deploymentSmtpPath = "/v1/smtp-configurations";
export const projectSmtpPath = `${projectPath}/smtp-configurations` as const;
export const projectParams = (projectId: string) => ({ path: { project_id: projectId } });
export const appParams = (projectId: string, applicationId: string) => ({
  path: { project_id: projectId, application_id: applicationId },
});
export const userParams = (projectId: string, userId: string) => ({
  path: { project_id: projectId, user_id: userId },
});
