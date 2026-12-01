# owlauth-types

Public HTTP DTOs and OpenAPI 3.1 documents for the OwlAuth v1 backend rewrite.
Runtime, Server API, and Control have separate paths, credential schemes, and
error envelopes. Control OpenAPI is the operation inventory for Control MCP;
MCP transport messages are not HTTP DTOs. Business operation documents define
the Wave 2 target, not the running Wave 1 shell.

Export a document from the repository root:

```bash
cargo run -p owlauth-types --bin export-openapi -- runtime
cargo run -p owlauth-types --bin export-openapi -- server
cargo run -p owlauth-types --bin export-openapi -- control
```

Pass an optional output path after the plane name. JSON export is deterministic;
edit the Rust DTOs and operation declarations, not the generated output.

[BSD 3-Clause](LICENSE).
