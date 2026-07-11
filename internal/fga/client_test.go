package fga_test

import (
	"context"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/openfga/go-sdk/client"

	"github.com/mhockenbury/identity-provider/internal/fga"
)

// Integration tests for the query wrappers (ListObjects/ListUsers).
// They provision their own store + model + tuple corpus, so they're
// hermetic given a reachable OpenFGA. Skipped if OpenFGA isn't up —
// same convention as the postgres store tests.

const defaultFGAURL = "http://localhost:8081"

// fgaTestClient stands up a fresh store, uploads the combined modular
// model, and returns a client bound to both. Skips if OpenFGA is down.
func fgaTestClient(t *testing.T) *client.OpenFgaClient {
	t.Helper()
	apiURL := os.Getenv("OPENFGA_API_URL")
	if apiURL == "" {
		apiURL = defaultFGAURL
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bootstrap, err := fga.NewClient(fga.Config{APIURL: apiURL})
	if err != nil {
		t.Fatalf("build bootstrap client: %v", err)
	}
	storeID, err := fga.CreateStore(ctx, bootstrap, "fga-wrapper-test")
	if err != nil {
		t.Skipf("openfga not reachable: %v", err)
	}

	c, err := fga.NewClient(fga.Config{APIURL: apiURL, StoreID: storeID})
	if err != nil {
		t.Fatalf("build store-bound client: %v", err)
	}
	modelJSON, err := fga.CombinedModelJSON()
	if err != nil {
		t.Fatalf("combine model: %v", err)
	}
	if _, err := fga.UploadModelJSON(ctx, c, modelJSON); err != nil {
		t.Fatalf("upload model: %v", err)
	}
	return c
}

// seedCorpus writes the shared inheritance fixture used by both tests:
//
//	alice  owner  folder:root       → viewer/editor of everything under it
//	bob    member group:eng
//	group:eng#member editor folder:root
//	folder:root parent document:d1
//	folder:root parent document:d2
//
// So on document:d1 the EFFECTIVE viewers include alice (owner→viewer,
// inherited) and bob (group editor→viewer, inherited) — neither of which
// is a direct tuple on the document. That's the whole point: the wrappers
// must return the resolved set, not just direct grants.
func seedCorpus(t *testing.T, c *client.OpenFgaClient) {
	t.Helper()
	ctx := context.Background()
	tuples := []client.ClientTupleKey{
		{User: "user:alice", Relation: "owner", Object: "folder:root"},
		{User: "user:bob", Relation: "member", Object: "group:eng"},
		{User: "group:eng#member", Relation: "editor", Object: "folder:root"},
		{User: "folder:root", Relation: "parent", Object: "document:d1"},
		{User: "folder:root", Relation: "parent", Object: "document:d2"},
	}
	if err := fga.WriteTuples(ctx, c, tuples); err != nil {
		t.Fatalf("seed corpus: %v", err)
	}
}

func TestListObjects_ReturnsEffectiveSet(t *testing.T) {
	c := fgaTestClient(t)
	seedCorpus(t, c)
	ctx := context.Background()

	// alice owns folder:root, so she's an effective viewer of both docs
	// under it via inheritance — even with no direct tuple on either doc.
	got, err := fga.ListObjects(ctx, c, "user:alice", "viewer", "document")
	if err != nil {
		t.Fatalf("ListObjects: %v", err)
	}
	sort.Strings(got)
	want := []string{"document:d1", "document:d2"}
	if !equal(got, want) {
		t.Errorf("alice viewer documents = %v, want %v", got, want)
	}
}

func TestListUsers_ReturnsEffectiveSet(t *testing.T) {
	c := fgaTestClient(t)
	seedCorpus(t, c)
	ctx := context.Background()

	// Who can view document:d1? OpenFGA's ListUsers resolves group
	// members down to CONCRETE users: alice (owner→viewer, inherited) and
	// bob (member of group:eng, which is editor→viewer, inherited). The
	// group itself is not returned by the "group" filter because no
	// group object is *directly* a viewer — it's an intermediary, not an
	// endpoint. This is the useful behavior for the inspector's "who can
	// touch this" column; naming the group as the *reason* is the
	// explainer's job, not ListUsers'.
	got, err := fga.ListUsers(ctx, c, "document:d1", "viewer", "user", "group")
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	sort.Strings(got)
	want := []string{"user:alice", "user:bob"}
	if !equal(got, want) {
		t.Errorf("viewers of document:d1 = %v, want %v", got, want)
	}
}

func TestListUsers_RejectsBadObject(t *testing.T) {
	// Pure input validation — no live server needed, so this always runs.
	_, err := fga.ListUsers(context.Background(), &client.OpenFgaClient{}, "no-colon", "viewer", "user")
	if err == nil {
		t.Fatal("expected error for object without type:id form")
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
