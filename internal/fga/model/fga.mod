# Modular-model manifest. Lists the module files that combine into one
# authorization model. See docs/authz-control-plane.md (Decision 1).
#
# core — IdP-owned shared primitives (user, group). Every app's module
#        reuses these; group membership is synced from identity via the
#        transactional outbox.
# docs — the docs-api app's resource model (folder, document). Owned by
#        that app, not the IdP core. New apps add their own module here.
#
# schema is the COMBINED model's schema version (1.2 is required for
# modular models — 1.1 predates the `module`/`extend type` syntax).
schema: '1.2'
contents:
  - core.fga
  - docs.fga
