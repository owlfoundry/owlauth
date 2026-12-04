# Configure an identity provider

In **Control Console → Project → Identity Providers**, choose Google, GitHub, or Custom OIDC. Choose the provider key and copy the displayed **Callback URI** before creating the upstream client. Register it exactly as shown: it is on your OwlAuth Auth origin, not your Control origin or your application's redirect URI. Changing the provider key before you save changes this URI.

## Google {#google}

1. In [Google Auth Platform](https://console.cloud.google.com/auth/overview), select a Google Cloud project. Set up **Branding** and **Audience** (the OAuth consent screen). For an external app in testing, add the account you will use as a test user. Configure publishing for your intended audience before production use.
2. Under **Clients**, create an OAuth client of type **Web application**. Under **Authorized redirect URIs**, paste the Callback URI from OwlAuth. **Authorized JavaScript origins** is a different field; it does not register the callback.
3. Copy the **Client ID** and **Client Secret** into OwlAuth and save. The preset fixes the issuer to `https://accounts.google.com` and defaults to `openid`, `email`, and `profile`.

## GitHub {#github}

1. In [GitHub Developer settings → OAuth Apps](https://github.com/settings/developers), register a new **OAuth App**, not a GitHub App. Provide the app name and a homepage URL for your application.
2. Set **Authorization callback URL** to the Callback URI from OwlAuth. A GitHub OAuth App supports one callback URL; use separate OAuth Apps for deployments that require different callbacks.
3. Generate a client secret, copy the **Client ID** and **Client Secret** into OwlAuth, and save. The preset defaults to `read:user` and `user:email`.

## Custom OIDC {#custom-oidc}

1. Register a confidential Web client at your OpenID Connect provider for authorization code flow with PKCE (`S256`). The provider must support RS256 ID tokens and either `client_secret_post` or `client_secret_basic` for token exchange.
2. Add the exact Callback URI to the client's registered redirect URIs. In OwlAuth, provide the discovery issuer (not the authorization endpoint), client ID, client secret, and scopes. Include `openid`; add `email` and `profile` if needed and supported.
3. Use **Test discovery and outbound access** to check metadata and network policy before saving. This test does not verify credentials, the registered callback, or sign-in.

## Connect to an application

After saving, use **Connect applications** to enable the method for specific applications. Open the application to copy its SDK settings and register that application's own redirect URI. Start a real sign-in from the application to verify the upstream registration. You can manage the same connection later from the provider detail or the application's **Authentication** tab.

OwlAuth identifies upstream accounts by issuer and subject, not email. A verified email can be included as a user profile field if the upstream provider supplies it and the application requests the field. It does not automatically link accounts or replace OwlAuth's own email proof.

## Outbound allowlist

If the Project uses an outbound origin allowlist, add every origin required by each enabled provider. Public address validation still applies.

| Provider | Required HTTPS origins |
| --- | --- |
| Google | `https://accounts.google.com`, `https://oauth2.googleapis.com`, `https://www.googleapis.com` |
| GitHub | `https://github.com`, `https://api.github.com` |
| Custom OIDC | The issuer and the discovered authorization, token, and JWKS origins |

See [Hosted Auth UI and Control Console](web-surfaces.md) and [Runtime SDKs](sdks.md).
