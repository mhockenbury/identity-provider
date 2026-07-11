// Package fga wraps openfga/go-sdk with the tiny bit of ergonomics we
// need: loading the DSL model, constructing a client from env config,
// and surfacing idiomatic errors.
//
// Kept deliberately thin: almost all real work happens in the SDK.
// This package holds the adapters between "our Go types + env vars"
// and "SDK method calls." The outbox worker (cmd/outbox-worker) and
// the admin CLI (`idp fga init`) both use this package.
package fga

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	openfga "github.com/openfga/go-sdk"
	"github.com/openfga/go-sdk/client"
	"github.com/openfga/go-sdk/credentials"
)

// Config is the minimal set of fields needed to build a client. Fields
// come from env vars (OPENFGA_API_URL, OPENFGA_STORE_ID, OPENFGA_AUTHORIZATION_MODEL_ID).
// StoreID + AuthorizationModelID are optional at Client construction time
// — `idp fga init` builds a client without a StoreID (to create one),
// and other callers pass it through after that.
type Config struct {
	APIURL               string
	StoreID              string // empty at bootstrap
	AuthorizationModelID string // empty at bootstrap

	// APIToken is optional. Local OpenFGA runs without auth; hosted
	// Auth0 FGA or secured OpenFGA deployments use this as a bearer token.
	APIToken string
}

// NewClient builds an OpenFGA SDK client from Config. Used by the worker,
// the init CLI, and (later) docs-api.
func NewClient(cfg Config) (*client.OpenFgaClient, error) {
	clientCfg := client.ClientConfiguration{
		ApiUrl:               cfg.APIURL,
		StoreId:              cfg.StoreID,
		AuthorizationModelId: cfg.AuthorizationModelID,
	}
	if cfg.APIToken != "" {
		clientCfg.Credentials = &credentials.Credentials{
			Method: credentials.CredentialsMethodApiToken,
			Config: &credentials.Config{ApiToken: cfg.APIToken},
		}
	}

	c, err := client.NewSdkClient(&clientCfg)
	if err != nil {
		return nil, fmt.Errorf("openfga: build client: %w", err)
	}
	return c, nil
}

// CreateStore creates a new store with the given name. Used ONCE at
// first setup (via `idp fga init`); subsequent runs reuse the printed
// store ID via the OPENFGA_STORE_ID env var.
//
// Returns the store ID.
func CreateStore(ctx context.Context, c *client.OpenFgaClient, name string) (string, error) {
	resp, err := c.CreateStore(ctx).
		Body(client.ClientCreateStoreRequest{Name: name}).
		Execute()
	if err != nil {
		return "", fmt.Errorf("openfga: create store: %w", err)
	}
	return resp.Id, nil
}

// UploadModelJSON uploads a pre-combined authorization model (JSON, as
// produced by fga.CombinedModelJSON from the modular DSL) and returns the
// new model ID.
//
// `idp fga init` calls this after CreateStore. The model arrives already
// in JSON because modular models are combined + protojson-marshalled in
// model.go — no DSL parse step here. Subsequent model changes would be a
// separate `idp fga update-model` workflow (not implemented; updating a
// model creates a new version, and old tuples still work against it
// because FGA preserves backward-compatible model edits).
func UploadModelJSON(ctx context.Context, c *client.OpenFgaClient, modelJSON string) (string, error) {
	var body openfga.WriteAuthorizationModelRequest
	if err := json.Unmarshal([]byte(modelJSON), &body); err != nil {
		return "", fmt.Errorf("unmarshal model json: %w", err)
	}

	resp, err := c.WriteAuthorizationModel(ctx).Body(body).Execute()
	if err != nil {
		return "", fmt.Errorf("openfga: write authorization model: %w", err)
	}
	return resp.AuthorizationModelId, nil
}

// WriteTuples writes a batch of tuples. `openfga/go-sdk` supports Writes
// and Deletes in a single atomic call via the Write API; the outbox
// worker splits a batch by kind and calls WriteAndDelete.
func WriteTuples(ctx context.Context, c *client.OpenFgaClient, tuples []client.ClientTupleKey) error {
	if len(tuples) == 0 {
		return nil
	}
	_, err := c.Write(ctx).Body(client.ClientWriteRequest{
		Writes: tuples,
	}).Execute()
	if err != nil {
		return fmt.Errorf("openfga: write tuples: %w", err)
	}
	return nil
}

// WriteAndDelete calls the Write API with both Writes and Deletes in a
// single atomic request. Either all operations succeed or all fail.
// The worker uses this to batch a mixed set of outbox events into one
// FGA round-trip.
//
// idempotent=true sets OnDuplicateWrites="ignore" + OnMissingDeletes="ignore",
// so a retried batch that already partly-applied (worker crashed mid-ack)
// won't fail. The outbox guarantees at-least-once delivery; ignoring
// duplicates turns that into effectively-once at the FGA layer.
func WriteAndDelete(ctx context.Context, c *client.OpenFgaClient,
	writes []client.ClientTupleKey,
	deletes []client.ClientTupleKeyWithoutCondition,
	idempotent bool,
) error {
	if len(writes) == 0 && len(deletes) == 0 {
		return nil
	}
	body := client.ClientWriteRequest{}
	if len(writes) > 0 {
		body.Writes = writes
	}
	if len(deletes) > 0 {
		body.Deletes = deletes
	}

	req := c.Write(ctx).Body(body)
	if idempotent {
		req = req.Options(client.ClientWriteOptions{
			Conflict: client.ClientWriteConflictOptions{
				OnDuplicateWrites: client.CLIENT_WRITE_REQUEST_ON_DUPLICATE_WRITES_IGNORE,
				OnMissingDeletes:  client.CLIENT_WRITE_REQUEST_ON_MISSING_DELETES_IGNORE,
			},
		})
	}
	_, err := req.Execute()
	return err
}

// Check is used by docs-api (layer 9) and by tests. Thin wrapper
// returning a simple bool.
func Check(ctx context.Context, c *client.OpenFgaClient, user, relation, object string) (bool, error) {
	resp, err := c.Check(ctx).Body(client.ClientCheckRequest{
		User:     user,
		Relation: relation,
		Object:   object,
	}).Execute()
	if err != nil {
		return false, fmt.Errorf("openfga: check: %w", err)
	}
	if resp.Allowed == nil {
		return false, nil
	}
	return *resp.Allowed, nil
}

// ListObjects returns every object of objectType that user has the given
// relation to — the effective (inheritance-resolved) set, not just
// directly-written tuples. Used by the permission inspector to build a
// user's "what can they access" rows. See docs/authz-control-plane.md.
//
// objectType is the bare type name ("document"), NOT a fga.Type* prefix
// (which includes the trailing colon). Returned objects are full
// "type:id" strings ("document:d1"), consistent with what Check takes.
//
// Cost note: this is ONE relation on ONE type per call. A full
// per-user matrix is O(types × relations) of these — the inspector
// paginates + scopes rather than fanning out unbounded.
func ListObjects(ctx context.Context, c *client.OpenFgaClient, user, relation, objectType string) ([]string, error) {
	resp, err := c.ListObjects(ctx).Body(client.ClientListObjectsRequest{
		User:     user,
		Relation: relation,
		Type:     objectType,
	}).Execute()
	if err != nil {
		return nil, fmt.Errorf("openfga: list objects: %w", err)
	}
	return resp.Objects, nil
}

// ListUsers returns every user (of the given userTypes) that has the
// relation to object — the inverse of ListObjects. Used by the inspector
// to build a resource's "who can touch this" columns.
//
// object is a full "type:id" string ("document:d1"). userTypes are bare
// type names to include in the result ("user", "group"); at least one is
// required. Returned users are full identifiers: direct users come back
// as "user:alice"; usersets as "group:eng#member".
//
// The OpenFGA ListUsers API accepts EXACTLY ONE user-type filter per
// call (a documented constraint we hit in testing), so this wrapper
// issues one call per requested type and merges the results — presenting
// a single logical "users + groups" query to callers.
func ListUsers(ctx context.Context, c *client.OpenFgaClient, object, relation string, userTypes ...string) ([]string, error) {
	objType, objID, ok := strings.Cut(object, ":")
	if !ok {
		return nil, fmt.Errorf("fga: list users: object %q is not type:id", object)
	}
	if len(userTypes) == 0 {
		return nil, fmt.Errorf("fga: list users: at least one user type required")
	}

	var out []string
	obj := openfga.FgaObject{Type: objType, Id: objID}
	for _, ut := range userTypes {
		resp, err := c.ListUsers(ctx).Body(client.ClientListUsersRequest{
			Object:      obj,
			Relation:    relation,
			UserFilters: []openfga.UserTypeFilter{{Type: ut}},
		}).Execute()
		if err != nil {
			return nil, fmt.Errorf("openfga: list users (type %q): %w", ut, err)
		}
		for _, u := range resp.Users {
			out = append(out, formatUser(u))
		}
	}
	return out, nil
}

// formatUser renders an SDK User result back into the "type:id" /
// "type:id#relation" string form we use everywhere else. A ListUsers
// result is one of: a concrete object, a userset, or a typed wildcard.
func formatUser(u openfga.User) string {
	switch {
	case u.Object != nil:
		return u.Object.Type + ":" + u.Object.Id
	case u.Userset != nil:
		return u.Userset.Type + ":" + u.Userset.Id + "#" + u.Userset.Relation
	case u.Wildcard != nil:
		return u.Wildcard.Type + ":*"
	default:
		return ""
	}
}

// DirectTuple is a single stored relationship tuple as returned by Read.
// Unlike ListObjects/ListUsers (which return the *effective*,
// inheritance-resolved set), Read returns only tuples that were
// explicitly written. The inspector uses this to label a grant as
// "direct" vs "inherited".
type DirectTuple struct {
	User     string
	Relation string
	Object   string
}

// ReadTuples returns the directly-written tuples matching the given
// filter. Any of user/relation/object may be empty to widen the match
// (e.g. object="document:d1", others empty → every direct grant on d1).
// This is exact-match on whatever fields are set — it does NOT resolve
// inheritance or group expansion (that's ListObjects/ListUsers).
//
// Pagination note: this reads only the first page. For the inspector's
// per-resource view that's fine (a single doc has few direct tuples);
// a full-store dump would need to follow the continuation token.
func ReadTuples(ctx context.Context, c *client.OpenFgaClient, user, relation, object string) ([]DirectTuple, error) {
	body := client.ClientReadRequest{}
	if user != "" {
		body.User = &user
	}
	if relation != "" {
		body.Relation = &relation
	}
	if object != "" {
		body.Object = &object
	}

	resp, err := c.Read(ctx).Body(body).Execute()
	if err != nil {
		return nil, fmt.Errorf("openfga: read: %w", err)
	}
	out := make([]DirectTuple, 0, len(resp.Tuples))
	for _, tk := range resp.Tuples {
		key := tk.GetKey()
		out = append(out, DirectTuple{
			User:     key.User,
			Relation: key.Relation,
			Object:   key.Object,
		})
	}
	return out, nil
}

// ErrStoreNotConfigured is returned when a caller that needs a
// StoreID builds a client without setting one.
var ErrStoreNotConfigured = errors.New("fga: OPENFGA_STORE_ID not set")

// TupleWithoutCondition strips the optional Condition field from a
// ClientTupleKey. Needed because the Delete API takes
// ClientTupleKeyWithoutCondition (tuples with conditions can't be
// deleted via the same exact-match path).
//
// For our use case (no conditions on tuples) this is a no-op transform,
// but the SDK's type signatures require it.
func TupleWithoutCondition(t client.ClientTupleKey) client.ClientTupleKeyWithoutCondition {
	return client.ClientTupleKeyWithoutCondition{
		User:     t.User,
		Relation: t.Relation,
		Object:   t.Object,
	}
}
