# Configure an identity provider

In **Control Console → Project → Identity Providers**, choose Google, GitHub, Feishu / Lark, or Custom OIDC. Choose the provider key and copy the displayed **Callback URI** before creating the upstream client. Register it exactly as shown: it is on your OwlAuth Auth origin, not your Control origin or your application's redirect URI. Changing the provider key before you save changes this URI.

## Google {#google}

1. In [Google Auth Platform](https://console.cloud.google.com/auth/overview), select a Google Cloud project. Set up **Branding** and **Audience** (the OAuth consent screen). For an external app in testing, add the account you will use as a test user. Configure publishing for your intended audience before production use.
2. Under **Clients**, create an OAuth client of type **Web application**. Under **Authorized redirect URIs**, paste the Callback URI from OwlAuth. **Authorized JavaScript origins** is a different field; it does not register the callback.
3. Copy the **Client ID** and **Client Secret** into OwlAuth and save. The preset fixes the issuer to `https://accounts.google.com` and defaults to `openid`, `email`, and `profile`.

## GitHub {#github}

1. In [GitHub Developer settings → OAuth Apps](https://github.com/settings/developers), register a new **OAuth App**, not a GitHub App. Provide the app name and a homepage URL for your application.
2. Set **Authorization callback URL** to the Callback URI from OwlAuth. A GitHub OAuth App supports one callback URL; use separate OAuth Apps for deployments that require different callbacks.
3. Generate a client secret, copy the **Client ID** and **Client Secret** into OwlAuth, and save. The preset defaults to `read:user` and `user:email`.

## Feishu / Lark {#feishu-lark}

1. In **Providers**, select **Feishu / Lark** and choose the platform that hosts your app: **Feishu** (`open.feishu.cn`) or **Lark** (`open.larksuite.com`). Create or select an app in the [Feishu Open Platform](https://open.feishu.cn/app) or [Lark Developer Console](https://open.larksuite.com/app).
2. Copy the displayed callback URI and add it exactly as shown under **Security Settings → Redirect URLs**. From **Credentials & Basic Info**, copy the **App ID** and **App Secret** into OwlAuth. Leave **Scopes** blank for basic sign-in; only add scopes already granted to the upstream app.
3. To restrict sign-in to a single company, enter its tenant key under **Advanced settings**. If configured, login requires the exact key in the upstream user information. If left blank, eligible users from any tenant authorized by the upstream app can sign in.
4. Publish or enable the app in Feishu or Lark and confirm that it is available to the intended users. In OwlAuth, save the provider, connect it to your applications, and try a real sign-in. The outbound test checks the endpoint policy, not the app credentials or registration.

OwlAuth uses each app's `open_id` for identity. It does not treat Feishu or Lark email addresses as verified. Upgrade the Control CLI before creating this provider so it can read the Project's provider list. Upgrade existing Runtime SDKs before assigning this provider: SDK versions that predate this feature reject the new `feishu` kind in the application's provider list. When upgrading the Rust SDK, add `ProviderKind::Feishu` to exhaustive matches on `ProviderKind`.

## Custom OIDC {#custom-oidc}

1. Register a confidential web client for the authorization-code flow with `S256` PKCE. OwlAuth supports `RS256/384/512`, `PS256/384/512`, `ES256/384`, and `EdDSA` (Ed25519) ID tokens. Register the callback URI exactly as shown.
2. Enter the issuer URL from discovery, the client ID, the client secret, and the scopes. Include `openid` and add `profile` or `email` as needed. For Microsoft Entra ID, use the concrete tenant-ID v2 issuer, not `common` or `organizations`.
3. Under **Advanced settings**, select the client authentication method registered upstream if it requires one explicitly. **Automatic** prefers `client_secret_post` if advertised and uses `client_secret_basic` if it is the only supported method or the provider omits the list.
4. Run **Test discovery and outbound access**. Review the discovered endpoints, signing algorithms, and policy messages. This check does not test credentials, the registered callback, or whether the provider enforces PKCE. If the provider omits PKCE metadata, confirm that a fresh authorization code fails to exchange with a missing or wrong verifier before enabling **Allow omitted metadata; I verified S256**. A provider that advertises methods without `S256` remains incompatible.

For missing profile attributes, OwlAuth can use a provider's JSON UserInfo endpoint when the corresponding scopes are requested and the token exchange yields a Bearer access token. JWT UserInfo is unsupported. The ID token remains the identity proof; an unavailable UserInfo endpoint does not prevent login.

## Connect to an application

After saving, use **Connect applications** to enable the method for specific applications. Open the application to copy its SDK settings and register that application's own redirect URI. Start a real sign-in from the application to verify the upstream registration. You can manage the same connection later from the provider detail or the application's **Authentication** tab.

OwlAuth identifies upstream accounts by issuer and subject, not email. A verified email can be included as a user profile field if the upstream provider supplies it and the application requests the field. It does not automatically link accounts or replace OwlAuth's own email proof.

## Outbound allowlist

If the Project uses an outbound origin allowlist, add every origin required by each enabled provider. Public address validation still applies.

| Provider | Required HTTPS origins |
| --- | --- |
| Google | `https://accounts.google.com`, `https://oauth2.googleapis.com`, `https://www.googleapis.com`, `https://openidconnect.googleapis.com` (UserInfo) |
| GitHub | `https://github.com`, `https://api.github.com` |
| Feishu | `https://accounts.feishu.cn`, `https://open.feishu.cn` |
| Lark | `https://accounts.larksuite.com`, `https://open.larksuite.com` |
| Custom OIDC | The issuer and the discovered authorization, token, JWKS, and optional UserInfo origins |

For internal providers, add the private endpoint CIDRs and set `OWLAUTH_EGRESS_CA_FILE` to the PEM CA bundle if needed. The browser must also trust the provider’s HTTPS certificate.

See [Hosted Auth UI and Control Console](web-surfaces.md) and [Runtime SDKs](sdks.md).
