package admin

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"
	openfgaclient "github.com/openfga/go-sdk/client"

	"github.com/mhockenbury/identity-provider/internal/fga"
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
