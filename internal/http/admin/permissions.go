package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"
	openfgaclient "github.com/openfga/go-sdk/client"

	"github.com/mhockenbury/identity-provider/internal/fga"
	"github.com/mhockenbury/identity-provider/internal/outbox"
)

// The permission inspector — the READ surface over OpenFGA. Answers two
// questions for an admin:
//
//   GET /admin/api/permissions?user=<uuid>       what can this user access?
//   GET /admin/api/permissions?resource=<type:id>  who can touch this resource?
//
// Both return the EFFECTIVE (inheritance + group resolved) permission
// set via ListObjects/ListUsers, and cross-reference the directly-written
// tuples (Read) to label each grant "direct" vs "inherited". See
// docs/authz-control-plane.md.
//
// App-agnostic by design: the types and relations to inspect come from
// query params (?types=, ?relations=), defaulting to the docs app's
// model. The IdP core does not hardcode what a "document" is — that
// keeps this a control-plane surface, not a docs-specific one.

// defaultTypes / defaultRelations are the docs app's model, used when the
// caller doesn't specify. Most-privileged relation first so the UI can
// render owner→editor→viewer in a natural order.
var (
	defaultTypes     = []string{"document", "folder"}
	defaultRelations = []string{"owner", "editor", "viewer"}
)

// permissionRow is one (user, relation, resource) grant plus how it was
// obtained. Source is "direct" (an explicit tuple) or "inherited"
// (computed via ownership/parent/group rewrite).
type permissionRow struct {
	User     string `json:"user"`     // "user:<uuid>"
	Relation string `json:"relation"` // "viewer"
	Resource string `json:"resource"` // "document:d1"
	Source   string `json:"source"`   // "direct" | "inherited"
}

func listPermissions(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.FGA == nil {
			writeError(w, http.StatusServiceUnavailable, "fga_not_configured",
				"permission inspector requires OPENFGA_STORE_ID")
			return
		}

		userParam := strings.TrimSpace(r.URL.Query().Get("user"))
		resourceParam := strings.TrimSpace(r.URL.Query().Get("resource"))

		switch {
		case userParam != "" && resourceParam != "":
			writeError(w, http.StatusBadRequest, "bad_request",
				"specify user OR resource, not both")
		case userParam != "":
			inspectByUser(w, r, d, userParam)
		case resourceParam != "":
			inspectByResource(w, r, d, resourceParam)
		default:
			writeError(w, http.StatusBadRequest, "bad_request",
				"need ?user=<uuid> or ?resource=<type:id>")
		}
	}
}

// inspectByUser answers "what can this user access?" — a ListObjects per
// (type × relation), each object labelled direct/inherited by checking
// for an exact stored tuple.
func inspectByUser(w http.ResponseWriter, r *http.Request, d Deps, userParam string) {
	// Accept a bare UUID or a full "user:<uuid>" principal.
	uid := strings.TrimPrefix(userParam, fga.TypeUser)
	if _, err := uuid.Parse(uid); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "user must be a UUID or user:<uuid>")
		return
	}
	principal := fga.TypeUser + uid

	types := paramList(r, "types", defaultTypes)
	relations := paramList(r, "relations", defaultRelations)

	ctx := r.Context()
	rows := []permissionRow{}
	for _, typ := range types {
		for _, rel := range relations {
			objects, err := fga.ListObjects(ctx, d.FGA, principal, rel, typ)
			if err != nil {
				writeError(w, http.StatusBadGateway, "fga_error", err.Error())
				return
			}
			for _, obj := range objects {
				rows = append(rows, permissionRow{
					User:     principal,
					Relation: rel,
					Resource: obj,
					Source:   sourceFor(ctx, d.FGA, principal, rel, obj),
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": rows})
}

// inspectByResource answers "who can touch this resource?" — a ListUsers
// per relation, each user labelled direct/inherited.
func inspectByResource(w http.ResponseWriter, r *http.Request, d Deps, resource string) {
	if !strings.Contains(resource, ":") {
		writeError(w, http.StatusBadRequest, "bad_request", "resource must be type:id")
		return
	}
	relations := paramList(r, "relations", defaultRelations)
	// ListUsers resolves group members to concrete users; we ask for both
	// user and group types so a group that is *directly* granted also
	// surfaces. (Group members come back as user:<id>.)
	userTypes := paramList(r, "user_types", []string{"user", "group"})

	ctx := r.Context()
	rows := []permissionRow{}
	for _, rel := range relations {
		usersForRel, err := fga.ListUsers(ctx, d.FGA, resource, rel, userTypes...)
		if err != nil {
			writeError(w, http.StatusBadGateway, "fga_error", err.Error())
			return
		}
		for _, u := range usersForRel {
			rows = append(rows, permissionRow{
				User:     u,
				Relation: rel,
				Resource: resource,
				Source:   sourceFor(ctx, d.FGA, u, rel, resource),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": rows})
}

// sourceFor labels a grant "direct" if an exact stored tuple
// (user, relation, object) exists, else "inherited". A ListUsers result
// may be a userset (user:<id> resolved from a group) — for those the
// direct-tuple lookup naturally returns nothing, so they read as
// inherited, which is correct (the direct tuple is on the *group*, not
// the user). Best-effort: a Read error degrades to "inherited" rather
// than failing the whole inspection.
func sourceFor(ctx context.Context, c *openfgaclient.OpenFgaClient, user, relation, object string) string {
	direct, err := fga.ReadTuples(ctx, c, user, relation, object)
	if err != nil {
		return "inherited"
	}
	if len(direct) > 0 {
		return "direct"
	}
	return "inherited"
}

// paramList parses a comma-separated query param into a trimmed,
// non-empty slice, falling back to def when absent/blank.
func paramList(r *http.Request, key string, def []string) []string {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return def
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return def
	}
	return out
}

// --- editor (write surface) ---
//
// Grant and revoke route through the transactional outbox rather than
// writing to FGA directly (docs/authz-control-plane.md, Decision 2): the
// enqueue commits atomically, the worker applies it with retry/dedup, and
// the outbox row is the raw material for the audit log. Because the write
// is asynchronous, both handlers return 202 Accepted — the tuple is not
// live in FGA until the worker drains the row (usually sub-second).

// grantReq is the POST body. AppID is optional (defaults to "docs" — the
// only app with a module today); user/relation/object are the FGA tuple.
type grantReq struct {
	AppID    string `json:"app_id"`
	User     string `json:"user"`
	Relation string `json:"relation"`
	Object   string `json:"object"`
}

func grantPermission(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req grantReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "malformed JSON")
			return
		}
		user, relation, object, ok := validateTuple(w, req.User, req.Relation, req.Object)
		if !ok {
			return
		}
		actor, ok := actorID(w, r)
		if !ok {
			return
		}
		event := outbox.PermissionGranted{
			AppID:    appIDOrDefault(req.AppID),
			User:     user,
			Relation: relation,
			Object:   object,
			ActorID:  actor,
		}
		if !enqueueInTx(w, r, d, event) {
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":   "queued",
			"user":     user,
			"relation": relation,
			"object":   object,
		})
	}
}

// revokePermission takes the tuple via query params (DELETE carries no
// body by convention — mirrors the outbox delete-by-id endpoint).
func revokePermission(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		user, relation, object, ok := validateTuple(w,
			q.Get("user"), q.Get("relation"), q.Get("object"))
		if !ok {
			return
		}
		actor, ok := actorID(w, r)
		if !ok {
			return
		}
		event := outbox.PermissionRevoked{
			AppID:    appIDOrDefault(q.Get("app_id")),
			User:     user,
			Relation: relation,
			Object:   object,
			ActorID:  actor,
		}
		if !enqueueInTx(w, r, d, event) {
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "queued"})
	}
}

// validateTuple checks the three tuple fields are present and well-formed
// (user/object are "type:id", relation non-empty), writing a 400 and
// returning ok=false on the first problem. It does NOT check the relation
// against the model — an invalid relation surfaces as a worker-side FGA
// error, visible in the outbox admin view.
func validateTuple(w http.ResponseWriter, user, relation, object string) (string, string, string, bool) {
	user = strings.TrimSpace(user)
	relation = strings.TrimSpace(relation)
	object = strings.TrimSpace(object)
	switch {
	case user == "" || relation == "" || object == "":
		writeError(w, http.StatusBadRequest, "bad_request", "user, relation, and object are required")
	case !strings.Contains(user, ":"):
		writeError(w, http.StatusBadRequest, "bad_request", `user must be "type:id" (e.g. user:<uuid>)`)
	case !strings.Contains(object, ":"):
		writeError(w, http.StatusBadRequest, "bad_request", `object must be "type:id" (e.g. document:d1)`)
	default:
		return user, relation, object, true
	}
	return "", "", "", false
}

// actorID pulls the acting admin's UUID from the verified token subject
// (placed in ctx by Authenticate). Recorded on the event for the audit
// log. A missing/malformed subject is a 500 — Authenticate should have
// rejected it already, so reaching here is a wiring bug, not user input.
func actorID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	claims := claimsFromCtx(r.Context())
	if claims == nil {
		writeError(w, http.StatusInternalServerError, "server_error", "no auth claims in context")
		return uuid.Nil, false
	}
	id, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "token subject not a UUID")
		return uuid.Nil, false
	}
	return id, true
}

// enqueueInTx runs the outbox enqueue in its own transaction and commits.
// Same atomic pattern as the group-membership handlers, minus an
// identity-side row: a permission grant has no companion table (the tuple
// IS the state), so the tx wraps just the enqueue. Kept transactional
// anyway for consistency and so a future audit-log insert joins the same
// commit.
func enqueueInTx(w http.ResponseWriter, r *http.Request, d Deps, event outbox.Event) bool {
	tx, err := d.Pool.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return false
	}
	defer func() { _ = tx.Rollback(r.Context()) }()

	if err := outbox.Enqueue(r.Context(), tx, event); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return false
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return false
	}
	return true
}

// appIDOrDefault fills in the only app module that exists today when the
// caller omits app_id. Once the model/app registry lands this becomes a
// lookup + validation instead of a default.
func appIDOrDefault(appID string) string {
	if strings.TrimSpace(appID) == "" {
		return "docs"
	}
	return appID
}
