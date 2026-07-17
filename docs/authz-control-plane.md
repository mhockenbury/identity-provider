# AuthZ Control Plane — design

Status: **in progress** (started 2026-07-11). This doc captures the direction
for the next AuthZ layer and the decisions behind it. It is the source of truth
for the "why"; code comments carry the "how".

## Goal

Today the IdP's AuthZ surface is a one-directional, boolean pipeline: group
membership flows identity→FGA via the outbox, and `docs-api` does per-object
`Check()` calls. There is no admin surface for permissions.

We want to add, for IdP admins:

1. **Permission inspector** — see all currently-assigned permissions across all
   users (per-user and per-resource views). *(building first)*
2. **Permission editor** — grant/revoke a user or group a relation on a resource.
3. **Access explainer** — answer *how* a user has a given permission (the path).
4. **Model management** — register/extend the AuthZ model for apps that onboard.

## Decision 1: The IdP is an authorization *control plane*, not the docs app

The current model (`internal/fga/model.fga`) *is* the docs app's model — the IdP
knows what a `document` and `folder` are. That does not scale: every new app that
onboards would force a change to the IdP's core model, and the IdP would be
coupled to one app's resource semantics.

**Chosen shape: the IdP owns identity + groups (the genuinely shared primitives)
and offers AuthZ as a platform. Each app contributes its own resource types.**

Options weighed:

| Option | What it is | Verdict |
|--------|------------|---------|
| A. Extend current shared model | IdP model *is* the docs model; editor edits `document`/`folder` tuples directly | Rejected — couples IdP to one app; doesn't scale past the demo |
| **B. Control plane + modular models** | One FGA store; each app registers a model *module* (`docs.fga`, `billing.fga`) sharing `user`/`group` | **Chosen** |
| B′. Control plane + store-per-app | Same idea, hard isolation via one store per app | Deferred — stronger isolation but cross-app "all permissions" view must fan out over stores |
| C. Identity facts only | IdP emits users/groups, washes hands of resource perms | Rejected — kills the cross-app admin/inspection story that is the whole point |

We chose **B (one store, modular models)** because it keeps cross-app queries
free (single store) while decoupling resource semantics from the IdP core. This
is the real-world shape: Auth0 FGA / Okta / WorkOS all run variants of an
identity plane offering AuthZ as a platform.

### Modular models mechanics

OpenFGA [modular models](https://openfga.dev/docs/modeling/modular-models)
(v1.5+; we run v1.14.2) split one logical model across files combined by an
`fga.mod` manifest:

```
internal/fga/model/
  fga.mod          # manifest: schema version + contents list
  core.fga         # module core:  user, group   (IdP-owned, shared)
  docs.fga         # module docs:   folder, document (docs-api-owned)
```

- Each `.fga` starts with `module <name>`.
- A module can `extend type <T>` to add relations to a type declared elsewhere.
- Shared `user`/`group` live in `core`; every app's module reuses them.

We combine modules **in Go**, not via the `fga` CLI, to keep the single-binary
bootstrap (`idp fga init`) intact:
`transformer.TransformModuleFilesToModel([]ModuleFile, schemaVersion)` returns a
`*openfgav1.AuthorizationModel`, which we protojson-marshal into the go-sdk's
`WriteAuthorizationModel` body — the same DSL→JSON→SDK bridge the current
`UploadModelFromDSL` already uses, just module-aware.

### Model/app registry (new, later step)

A Postgres table maps apps to their published model so the admin UIs know which
types to render and the outbox worker knows which app a grant targets:

```
authz_app (
  app_id       text primary key,   -- e.g. 'docs'
  module_name  text not null,      -- e.g. 'docs'
  model_id     text,               -- OpenFGA authorization model id
  version      int,
  published_at timestamptz
)
```

`idp fga init` becomes `idp fga publish [--app <id>]`; publishing a new module
version writes a new model (FGA preserves backward-compatible edits).

## Decision 2: All FGA writes route through the outbox

Group membership already syncs via the transactional outbox
(`internal/outbox`). The **permission editor will use the same path** — new
`PermissionGranted` / `PermissionRevoked` events with matching `Translate`
cases — rather than writing to FGA directly.

Why not direct writes:
- Direct writes create a **second** write path into FGA (split-brain: outbox for
  membership, direct for grants) with no atomicity or retry guarantees.
- The outbox already gives at-least-once delivery, poison-pill handling, and an
  admin view (`/admin/api/outbox`).
- **The outbox table becomes the raw material for the audit log** (Decision 3).

Wrinkle: group-membership tuples are IdP-owned (`core`), but doc/folder grants
are app-owned (`docs`). The grant event carries an `app_id`/module so the worker
knows which model it is writing against. Event shape (draft):

```go
type PermissionGranted struct {
    AppID    string    // 'docs'  → routes to the right module/model
    User     string    // 'user:<uuid>' or 'group:<uuid>#member'
    Relation string    // 'viewer'
    Object   string    // 'document:<id>'
    ActorID  uuid.UUID // admin who made the change (for audit)
}
```

## Decision 3: Audit log (planned — build after editor)

Every permission change should be answerable: *who granted what to whom, when.*
The outbox already records the change and the actor; the audit log is a
**projection** over processed outbox rows (or a dedicated append-only table the
editor writes in the same tx as the outbox enqueue).

Planned surface:
- `authz_audit (id, actor_id, action, app_id, user, relation, object, created_at, outbox_id)`
- Written in the same transaction as the outbox enqueue (atomic with the grant).
- Admin API `GET /admin/api/audit?user=&resource=&actor=&since=` + a UI timeline.
- Feeds the explainer: "granted by admin:alice on 2026-07-09" alongside the path.

This is **deferred** — noted here so the editor's event shape (`ActorID`) is
designed for it now rather than retrofitted.

## Traceability research: how does OpenFGA answer "why does X have this?"

Findings (2026-07-11), because this drove the explainer design:

**OpenFGA has no dedicated "explain access" endpoint.** The primitives:

| API | Answers | Use for us |
|-----|---------|------------|
| `Check` | "Does user X have rel Y on obj Z?" → `bool` | No path info |
| `Expand` | "Who has rel Y on obj Z?" → **userset tree** (recursive rewrite) | **Building block for the explainer** — object-rooted, recurse to reach the user |
| `ListObjects` | "Which objects of type T can X access?" | Inspector (per-user rows) |
| `ListUsers` | "Who can access obj Z?" | Inspector (per-resource columns) |
| `Read` | Raw stored tuples (direct grants only) | Inspector "Source: direct vs inherited" |
| `Check` w/ `--trace-enabled` + OTEL | which tuple matched (resolution spans) | Observability angle, not a product API |

Key consequences:

1. **Inspector** = compose `ListObjects` (per type × relation, per user) and
   `ListUsers` (per relation, per resource). These return the **effective**
   (inheritance-resolved) set. `Read` returns only **direct** tuples — the
   difference is how we compute the "direct vs inherited" Source column cheaply.
   Cost is `O(users × types × relations)` for a full matrix — fine for the lab,
   but the UI scopes to one user or one resource + paginates. Do not silently
   ship the O(n²) fan-out.

2. **Explainer** = `Check` to confirm access, then walk `Expand(rel, object)`:
   DFS the userset tree (`direct` / `computed: editor` / `viewer from parent` /
   `group#member`), recursing into parents and computed relations until a branch
   bottoms out at the target user. First such branch is *a* path.
   - **v1 (cheaper):** Check-guided walk — probe candidate edges with `Check`,
     keep the true ones. Shows *a* path, not all.
   - **v2 (stretch):** full `Expand` tree traversal — shows *all* paths.

Sources:
[Relationship Queries](https://openfga.dev/docs/interacting/relationship-queries) ·
[Modular Models](https://openfga.dev/docs/modeling/modular-models) ·
[Contextual Tuples](https://openfga.dev/docs/interacting/contextual-tuples) ·
[Running in Production (trace flags)](https://openfga.dev/docs/best-practices/running-in-production)

## Build sequence

1. **Refactor `model.fga` → modular models** (`core` + `docs` + `fga.mod`),
   combine in Go, keep `idp fga init` working. *(current step)*
2. `fga.ListObjects` / `fga.ListUsers` wrappers in `internal/fga/client.go`
   (only `Check` existed). **Done.** Gotcha found in testing: the OpenFGA
   `ListUsers` API accepts *exactly one* user-type filter per call, so the
   wrapper loops per requested type ("user", "group") and merges. Both are
   integration-tested against the inheritance corpus (effective set, not
   just direct tuples) in `internal/fga/client_test.go`.
3. **Inspector API + UI** — effective perms, per-user & per-resource filters,
   Source = direct/inherited. *(first UI)* — **API done**: `GET
   /admin/api/permissions?user=<uuid>` (ListObjects per type×relation) and
   `?resource=<type:id>` (ListUsers per relation), Source labelled via
   `fga.ReadTuples` (direct tuple present → "direct", else "inherited").
   Types/relations are query params (`?types=`, `?relations=`) defaulting
   to the docs model — the IdP core stays app-agnostic. FGA client wired
   into the idp server from `OPENFGA_*` env (nil-safe: unset store → 503,
   rest of admin API unaffected). Handler integration-tested in
   `internal/http/admin/permissions_test.go`. **UI done**:
   `web/src/admin/PermissionsAdmin.tsx` at `/admin/permissions` — by-user /
   by-resource modes, direct/inherited badges. Verified end-to-end through
   the running server via the admin PKCE flow.
4. **Editor** via outbox `PermissionGranted/Revoked` events (adds `ActorID`).
   **Done.** `POST`/`DELETE /admin/api/permissions` enqueue grant/revoke
   events (payload: app_id, user, relation, object, actor_id) in a tx,
   mirroring the group-membership atomic pattern; the worker's existing
   Translate/WriteAndDelete path applies them. Async → 202 Accepted.
   Actor = verified token subject. `app_id` defaults to "docs" until the
   registry lands. UI: grant form + per-row revoke in
   `PermissionsAdmin.tsx` (inherited rows can't be revoked directly).
   Verified full loop end-to-end: grant → worker → FGA `allowed:true` →
   inspector shows `direct`; revoke → `allowed:false` → gone. Events +
   handlers unit/integration-tested (`internal/outbox`,
   `internal/http/admin/editor_test.go`).
5. **Audit log** — table + API + timeline UI. The `actor_id` on every
   grant/revoke event is already captured, so this is now mostly a
   projection over processed outbox rows + a read API + timeline UI.
6. **Explainer** (Check-guided walk → Expand-exhaustive stretch).
7. **Model-management UI** — register/publish app modules; model/app registry.

## Future enhancements (beyond the roadmap)

Ideas surfaced but not yet scheduled. Roughly ranked by impact-per-effort
for a system-design lab (this is subproject 2 of sysdesign-lab —
"interview-grade artifact" is a real goal, so distributed-authz depth and
observability score high). Captured here so they're recoverable cold.

1. **Consistency & staleness on the FGA read path** *(highest technical
   signal)*. Today grant→worker→FGA is eventually consistent and the UI
   papers over it with an 800ms sleep. This is exactly the
   Zanzibar/OpenFGA interview topic. OpenFGA supports a **consistency
   preference** (`MINIMIZE_LATENCY` default vs `HIGHER_CONSISTENCY`) and
   the concept of **Zookies / consistency tokens** to defeat the
   *new-enemy problem* (you revoke access, but a stale replica still
   answers `allowed`). Work: make docs-api's `Check` consistency-aware
   (opt into higher consistency on security-sensitive reads), replace the
   UI's `sleep(800)` with a designed choice (poll on a consistency token,
   or accept-and-label staleness), and — the real deliverable — a writeup
   of the staleness/new-enemy tradeoff with a Mermaid diagram. Turns a
   hand-wave into a decision. Refs: OpenFGA docs "Consistency" +
   "Zanzibar" new-enemy discussion.

2. **Outbox observability + visible DLQ** *(operational story)*. The
   worker has poison-pill quarantine but no metrics/health surface. Add a
   Prometheus `/metrics` endpoint exposing **outbox lag** (age of oldest
   unprocessed row), pending/failed counts, and FGA write latency; plus a
   small "sync health" widget in the admin UI (reuses the existing
   `/admin/api/outbox` data). Makes "how far behind is authz sync, and is
   it healthy" demoable rather than asserted. Low-moderate effort.

3. **Bulk grants + dry-run preview** *(differentiator over a CRUD form)*.
   Real consoles onboard a team at once. Add bulk grant/revoke, and a
   **dry-run**: before committing, compute "granting `editor` on
   `folder:X` to `group:eng` would give these N users access to these M
   docs" via `ListUsers`/`ListObjects`. The preview is a read-side
   *simulation of a write* — genuinely interesting, and a strong demo.

4. **Time-bound / conditional grants (ReBAC → ABAC)** *(compact, high
   "modern FGA" signal)*. OpenFGA 1.x supports **conditional
   relationships** (ABAC): a relation guarded by a CEL condition, e.g.
   `viewer until <timestamp>` or `editor only from <ip range>`. Add one
   conditioned relation to the model + a grant carrying the condition
   context (the tuple already flows through the outbox; the event payload
   grows a `condition` field). Small surface, shows ReBAC→ABAC fluency.
   Note: conditioned tuples change the Write/Delete shape — `fga.Check`
   would need a `context` param. Refs: OpenFGA "Conditions" / ABAC docs.

5. **Interview writeup for this layer** *(arguably highest ROI for the
   meta-goal)*. Per sysdesign-lab convention each subproject wants a
   polished writeup + tradeoffs + diagram. This design doc is good
   internal notes but not the artifact. A short "AuthZ control plane"
   writeup — the modular-model decision, outbox-as-write-path,
   direct-vs-inherited, and the traceability research finding (no native
   "explain" endpoint) — with a Mermaid diagram is what makes this *count*
   for interview prep. Cheaper than any feature; do it once the
   audit-log/explainer round out the story.

Also carried in the roadmap but worth restating as enhancements: the
**model/app registry** (step 7) is what elevates "IdP with a docs model"
to a genuine multi-app control plane — the strongest version of the whole
thesis, but the heaviest and most speculative with only one app today.

## New/changed code (running list)

- `internal/fga/model/` — modular DSL files + `fga.mod` (was `internal/fga/model.fga`)
- `internal/fga/model.go` — embed modules, `TransformModuleFilesToModel` combine
- `internal/fga/client.go` — `ListObjects`, `ListUsers`, `Expand` wrappers (later)
- `internal/outbox/{events,translate}.go` — `PermissionGranted/Revoked` (later)
- `internal/http/admin/` — `/permissions`, `/audit`, `/models` namespaces (later)
- `web/src/admin/` — Inspector, Editor, Explainer pages (later)
- new migrations — `authz_app`, `authz_audit` (later)
