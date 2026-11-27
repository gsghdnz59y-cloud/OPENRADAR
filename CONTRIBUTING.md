# Contributing

Thanks for helping improve OPENRADAR. This is an early-stage project; keep changes small, testable, and honest about limitations.

## Development checks

```sh
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings
```

Include tests for parsers, database migrations, imports, and report rendering. Do not add synthetic scan results to production code.

## Security and authorization

Do not add active collection unless it is opt-in, constrained to an explicit authorization allowlist, rate-limited, cancellable, and documented. Never add exploitation, destructive testing, credential collection, denial-of-service checks, or arbitrary command execution. A product/version string alone must not become a confirmed vulnerability. Keep evidence, confidence, and status separate.

Never commit API tokens, private investigation data, user databases, or real IP target lists. For vulnerability data sources, document the publisher, terms/license, authentication, rate limits, update cadence, and offline import path before integration.

## Pull requests

Describe behavior and limitations, provide reproduction steps, link tests, and include migration compatibility notes. Do not claim ARM64 support was tested unless it was actually built and exercised on ARM64.
