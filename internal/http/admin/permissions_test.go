package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/openfga/go-sdk/client"

	"github.com/mhockenbury/identity-provider/internal/fga"
)

// Integration tests for the permission inspector. They provision a fresh
// FGA store + the combined model + an inheritance corpus, then drive the
// listPermissions handler directly (auth is a separate, already-tested
// middleware layer). Skipped if OpenFGA isn't reachable — same
// convention as the outbox store tests.

const defaultFGAURL = "http://localhost:8081"

// aliceID / bobID are the seeded principals. Fixed UUIDs so assertions
// are stable and the user-param validation (which requires a UUID) passes.
const (
	aliceID = "11111111-1111-1111-1111-111111111111"
	bobID   = "22222222-2222-2222-2222-222222222222"
)

func inspectorDeps(t *testing.T) Deps {
	t.Helper()
	apiURL := os.Getenv("OPENFGA_API_URL")
	if apiURL == "" {
		apiURL = defaultFGAURL
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bootstrap, err := fga.NewClient(fga.Config{APIURL: apiURL})
	if err != nil {
		t.Fatalf("bootstrap client: %v", err)
	}
	storeID, err := fga.CreateStore(ctx, bootstrap, "inspector-test")
	if err != nil {
		t.Skipf("openfga not reachable: %v", err)
	}
	c, err := fga.NewClient(fga.Config{APIURL: apiURL, StoreID: storeID})
	if err != nil {
		t.Fatalf("store-bound client: %v", err)
	}
	modelJSON, err := fga.CombinedModelJSON()
	if err != nil {
		t.Fatalf("combine model: %v", err)
	}
	if _, err := fga.UploadModelJSON(ctx, c, modelJSON); err != nil {
		t.Fatalf("upload model: %v", err)
	}

	// Corpus: alice owns folder:root (→ inherited viewer of docs under
	// it); bob is in group:eng which is editor on folder:root; alice ALSO
	// gets a direct viewer tuple on document:d1 so we can assert the
	// direct-vs-inherited distinction.
	tuples := []client.ClientTupleKey{
		{User: "user:" + aliceID, Relation: "owner", Object: "folder:root"},
		{User: "user:" + bobID, Relation: "member", Object: "group:eng"},
		{User: "group:eng#member", Relation: "editor", Object: "folder:root"},
		{User: "folder:root", Relation: "parent", Object: "document:d1"},
		{User: "user:" + aliceID, Relation: "viewer", Object: "document:d1"},
	}
	if err := fga.WriteTuples(ctx, c, tuples); err != nil {
		t.Fatalf("seed corpus: %v", err)
	}
	return Deps{FGA: c}
}

type inspectResponse struct {
	Permissions []permissionRow `json:"permissions"`
}

func doInspect(t *testing.T, d Deps, query string) inspectResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/permissions?"+query, nil)
	rec := httptest.NewRecorder()
	listPermissions(d)(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got inspectResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v (body %s)", err, rec.Body.String())
	}
	return got
}

func TestInspectByUser(t *testing.T) {
	d := inspectorDeps(t)

	got := doInspect(t, d, "user="+aliceID+"&types=document&relations=viewer")

	// alice is a viewer of document:d1. The grant is DIRECT (we wrote an
	// explicit viewer tuple) even though she'd also inherit it via owner.
	var found *permissionRow
	for i := range got.Permissions {
		if got.Permissions[i].Resource == "document:d1" {
			found = &got.Permissions[i]
		}
	}
	if found == nil {
		t.Fatalf("expected a viewer row on document:d1, got %+v", got.Permissions)
	}
	if found.Source != "direct" {
		t.Errorf("source = %q, want direct (explicit tuple written)", found.Source)
	}
}

func TestInspectByUser_InheritedSource(t *testing.T) {
	d := inspectorDeps(t)

	// alice is an EDITOR of document:d1 only by inheritance (owner of the
	// parent folder) — no direct editor tuple exists on the doc.
	got := doInspect(t, d, "user="+aliceID+"&types=document&relations=editor")

	var found *permissionRow
	for i := range got.Permissions {
		if got.Permissions[i].Resource == "document:d1" {
			found = &got.Permissions[i]
		}
	}
	if found == nil {
		t.Fatalf("expected an editor row on document:d1, got %+v", got.Permissions)
	}
	if found.Source != "inherited" {
		t.Errorf("source = %q, want inherited (no direct editor tuple)", found.Source)
	}
}

func TestInspectByResource(t *testing.T) {
	d := inspectorDeps(t)

	// Who can view document:d1? alice (direct + owner-inherited) and bob
	// (group:eng member → editor→viewer, inherited). ListUsers resolves
	// the group down to user:bob.
	got := doInspect(t, d, "resource=document:d1&relations=viewer")

	seen := map[string]string{} // user → source
	for _, p := range got.Permissions {
		seen[p.User] = p.Source
	}
	if src, ok := seen["user:"+aliceID]; !ok {
		t.Errorf("alice missing from viewers: %+v", got.Permissions)
	} else if src != "direct" {
		t.Errorf("alice source = %q, want direct", src)
	}
	if src, ok := seen["user:"+bobID]; !ok {
		t.Errorf("bob missing from viewers: %+v", got.Permissions)
	} else if src != "inherited" {
		t.Errorf("bob source = %q, want inherited (via group)", src)
	}
}

func TestInspect_NilFGA_Returns503(t *testing.T) {
	// No live server needed — nil FGA is the "not configured" path.
	req := httptest.NewRequest(http.MethodGet, "/permissions?user="+aliceID, nil)
	rec := httptest.NewRecorder()
	listPermissions(Deps{})(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", rec.Code)
	}
}

func TestInspect_BadRequest(t *testing.T) {
	// Both params, or neither, is a 400 — and this must be checked BEFORE
	// the nil-FGA guard would matter, so give it a live (or skipped) dep.
	d := inspectorDeps(t)
	for _, q := range []string{"", "user=" + aliceID + "&resource=document:d1", "user=not-a-uuid"} {
		req := httptest.NewRequest(http.MethodGet, "/permissions?"+q, nil)
		rec := httptest.NewRecorder()
		listPermissions(d)(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("query %q: status = %d, want 400", q, rec.Code)
		}
	}
}
