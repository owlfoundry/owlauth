export interface ClientConfig {
  baseUrl: string;
  projectPublicId: string;
  applicationId: string;
  publishableKey: string;
  allowInsecureHttp?: boolean;
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
}

export interface PublicProvider {
  key: string;
  display_name: string;
  kind: "oidc" | "github" | "feishu";
  brand?: string | null;
}

export interface PublicApplicationConfig {
  project_id: string;
  application_id: string;
  application_name: string;
  providers: PublicProvider[];
  email_proof_modes: ("otp" | "magic_link")[];
}

export interface PublicJwk {
  kty: string;
  crv: string;
  alg: string;
  use: string;
  kid: string;
  x: string;
}

export interface JwksDocument { keys: PublicJwk[] }

export interface HostedNavigation {
  readonly hosted_url: string;
  readonly expires_at: string;
}

export interface PendingLogin extends HostedNavigation {
  readonly redirect_uri: string;
  readonly state: string;
  readonly pkce_verifier: string;
}

export interface ValidatedCallback { readonly handoff_code: string }

export interface SessionTokens {
  readonly access_token: string;
  readonly refresh_token: string;
  readonly token_type: string;
  readonly expires_in: number;
  readonly session_expires_at: string;
}

export interface SessionGrant {
  readonly tokens: SessionTokens;
  readonly idle_renewal_available: boolean;
}

export interface UserProjection {
  user_id: string;
  revision: number;
  display_name: string | null;
  picture_url: string | null;
  locale: string | null;
  verified_email: string | null;
}

export interface CurrentUser {
  project_id: string;
  application_id: string;
  user_id: string;
  projection: UserProjection;
  authenticated_at: string;
  session_expires_at: string;
}

export interface StartLoginOptions {
  /** Hosted UI language preference. Omit for compatibility with older servers. */
  ui_locale?: string;
  /** Exact Provider key from the application's public configuration. */
  provider_key?: string;
}

export interface BrowserLogoutOptions {
  ui_locale?: string;
}
