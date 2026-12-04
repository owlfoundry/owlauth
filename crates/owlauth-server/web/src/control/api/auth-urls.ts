export function tokenIssuer(authUrl: string, projectPublicId: string) {
  return `${authUrl}/projects/${encodeURIComponent(projectPublicId)}`;
}

export function providerCallback(authUrl: string, projectPublicId: string, key: string) {
  return /^[A-Za-z0-9_-]{1,64}$/u.test(key)
    ? `${tokenIssuer(authUrl, projectPublicId)}/auth/callback/${key}`
    : null;
}
