# Contributing

- **Engineering Charter:** Follow [AGENTS.md](AGENTS.md) for security invariants, vendor neutrality, entity provenance docs, two-tier directory `README.md` boundaries, centralized configuration, and deterministic testing standards.
- **Branches:** one branch per feature (`feat/…`, `fix/…`, `docs/…`, `spec/…`, `refactor/…`, `ci/…`), squash-merged into `main` via Pull Request after CI passes.
- **Commits:** Conventional Commits (`feat:`, `fix:`, `docs:`, `spec:`, `refactor:`, `ci:`, `chore:`).
- **Contract-first:** Update `spec/` schemas and golden fixtures before changing wire or FFI behavior.
