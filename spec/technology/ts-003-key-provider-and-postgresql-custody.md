# TS-003: Key-provider SPI and PostgreSQL custody

**Decision:** Use the [`owlauth-key-provider`](../../crates/owlauth-key-provider/) SPI for custody while PostgreSQL records the authority that selects each handle. The default software provider returns protected handles. A custom binary may register provider capabilities by ID and format. Register the capabilities each mode consumes; a reader must continue to resolve the exact provider and format of stored state after rotation.

| SPI capability | Responsibility |
| --- | --- |
| `SigningKeyProvisioner` | Provision, inspect, or destroy signing material from Control workflows. |
| `RuntimeSigner` | Sign the exact complete JWS signing input using a selected handle and context. |
| `ConfigurationSecretSealer` | Seal a write-only configuration secret under a typed owner context. |
| `ConfigurationSecretOpener` | Open a stored value only with matching provider format and owner context. |

Bind handles to deployment, Project when applicable, owner/purpose, material kind, and generation. Use domain separation and stable, explicit owner IDs. Keep provider format version distinct from the local envelope's active key version. Policy selects the writable registration; persisted handles select readers. Unknown formats, bad contexts, and unresolved provider registrations fail closed. Protect private material even in diagnostics and during provider error handling.

`StatelessHandle` creates no provider-side durable object. Its discarded handle has no orphaned side effect. `StableOperation` retries and inspection must return the byte-identical handle and public key for the same operation context, or fail closed. Use the `signing_key_operations` journal for durable external signing operations and their cleanup; it is not used for locally generated handles or writing configuration secrets. Do not assume selecting a new active provider upgrades historical protected state.
