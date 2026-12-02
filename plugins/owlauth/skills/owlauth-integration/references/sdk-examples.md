# Runtime SDK examples

Use the Project public ID, Application public ID, and Application publishable key. Keep pending login state protected and consume it once after validating the callback. The SDK does not provide a UI, navigate, persist credentials, or coordinate refresh across requests.

## TypeScript

```sh
pnpm add @owlauth/client
```

```typescript
import { Client } from "@owlauth/client";

const client = new Client({
  baseUrl: "https://auth.example.com",
  projectPublicId: "prj_example",
  applicationId: "app_example",
  publishableKey: "pk_example",
});

const pending = await client.startLogin("https://app.example.com/auth/callback");
// Keep pending transaction state protected on the application side.
// Send the browser to pending.hosted_url.

// On return, load the pending record for this browser, then consume it once.
const tokens = await client.completeLogin(callbackUrl, pending);
const user = await client.currentUser(tokens.access_token);
```

## Python

```sh
pip install owlauth-client
```

```python
from owlauth import Client

client = Client("https://auth.example.com", "prj_example", "app_example", "pk_example")
pending = client.start_login("https://app.example.com/auth/callback")
# Keep pending transaction state protected on the application side.
# Send the browser to pending.hosted_url.

# On return, load the pending record for this browser, then consume it once.
tokens = client.complete_login(callback_url, pending)
user = client.current_user(tokens.access_token)
```

## Rust

```sh
cargo add owlauth-client
```

```rust
use owlauth_client::{Client, ClientConfig};

let client = Client::new(ClientConfig::new(
    "https://auth.example.com",
    "prj_example",
    "app_example",
    "pk_example",
))?;
let pending = client.start_login("https://app.example.com/auth/callback").await?;
// Keep pending transaction state protected on the application side.
// Send the browser to pending.hosted_url.

// On return, load the pending record for this browser, then consume it once.
let tokens = client.complete_login(callback_url, &pending).await?;
let user = client.current_user(&tokens.access_token).await?;
```
