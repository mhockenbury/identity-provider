package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mhockenbury/identity-provider/internal/tokens"
)

// Integration tests for the permission editor (grant/revoke). The
// handler's job is to enqueue the right outbox row atomically — NOT to
// apply the tuple (that's the worker, covered in internal/outbox). So we
// assert on the fga_outbox row that lands, then clean it up. Skipped if
// postgres-idp isn't reachable.

const defaultIDPDSN = "postgres://idp:idp@localhost:5434/idp_test?sslmode=disable"

// Distinct actor UUID per test so the actor filter in outboxAfter
// uniquely identifies the row that test enqueued — the suite runs tests
// concurrently against the shared fga_outbox table.
const (
	actorGrant   = "33333333-3333-3333-3333-333333333331"
	actorRevoke  = "33333333-3333-3333-3333-333333333332"
	actorDefault = "33333333-3333-3333-3333-333333333333"
)

func editorPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		dsn = defaultIDPDSN
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil || pool.Ping(ctx) != nil {
		if pool != nil {
			pool.Close()
		}
		t.Skipf("postgres not reachable: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

// withActor injects verified admin claims the way Authenticate would, so
// actorID() can read the subject. Each test passes its own actor UUID.
func withActor(r *http.Request, actor string) *http.Request {
	claims := &tokens.AccessClaims{}
	claims.Subject = actor
	ctx := context.WithValue(r.Context(), claimsKey{}, claims)
	return r.WithContext(ctx)
}

// maxOutboxID snapshots the current highest outbox id. Paired with
// outboxAfter, it scopes assertions to the row THIS test enqueued —
// necessary because the suite runs tests concurrently and other tests
// also write outbox rows, so a bare "latest row" query would race.
func maxOutboxID(t *testing.T, pool *pgxpool.Pool) int64 {
	t.Helper()
	var id int64 // 0 when the table is empty (COALESCE)
	if err := pool.QueryRow(context.Background(),
		`SELECT COALESCE(MAX(id), 0) FROM fga_outbox`).Scan(&id); err != nil {
		t.Fatalf("snapshot outbox max id: %v", err)
	}
	return id
}

// outboxAfter reads the single row THIS test enqueued (id > snapshot,
// filtered by actor so a concurrent test's row can't be mistaken for
// ours), then deletes it so the test is self-cleaning.
func outboxAfter(t *testing.T, pool *pgxpool.Pool, sinceID int64, actor string) (eventType string, payload map[string]any) {
	t.Helper()
	ctx := context.Background()
	var id int64
	var raw []byte
	err := pool.QueryRow(ctx,
		`SELECT id, event_type, payload FROM fga_outbox
		 WHERE id > $1 AND payload->>'actor_id' = $2
		 ORDER BY id DESC LIMIT 1`, sinceID, actor).Scan(&id, &eventType, &raw)
	if err != nil {
		t.Fatalf("read outbox row (since %d, actor %s): %v", sinceID, actor, err)
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM fga_outbox WHERE id = $1`, id)
	})
	return eventType, payload
}

func TestGrantPermission_EnqueuesOutboxRow(t *testing.T) {
	pool := editorPool(t)
	d := Deps{Pool: pool}

	since := maxOutboxID(t, pool)
	body := `{"app_id":"docs","user":"user:alice","relation":"viewer","object":"document:d1"}`
	req := withActor(httptest.NewRequest(http.MethodPost, "/permissions",
		newBody(body)), actorGrant)
	rec := httptest.NewRecorder()
	grantPermission(d)(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body %s", rec.Code, rec.Body.String())
	}

	eventType, payload := outboxAfter(t, pool, since, actorGrant)
	if eventType != "permission_granted" {
		t.Errorf("event_type = %q, want permission_granted", eventType)
	}
	assertField(t, payload, "user", "user:alice")
	assertField(t, payload, "relation", "viewer")
	assertField(t, payload, "object", "document:d1")
	assertField(t, payload, "app_id", "docs")
	assertField(t, payload, "actor_id", actorGrant)
}

func TestRevokePermission_EnqueuesDeleteRow(t *testing.T) {
	pool := editorPool(t)
	d := Deps{Pool: pool}

	since := maxOutboxID(t, pool)
	req := withActor(httptest.NewRequest(http.MethodDelete,
		"/permissions?user=user:alice&relation=viewer&object=document:d1", nil), actorRevoke)
	rec := httptest.NewRecorder()
	revokePermission(d)(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body %s", rec.Code, rec.Body.String())
	}
	eventType, payload := outboxAfter(t, pool, since, actorRevoke)
	if eventType != "permission_revoked" {
		t.Errorf("event_type = %q, want permission_revoked", eventType)
	}
	assertField(t, payload, "object", "document:d1")
	assertField(t, payload, "actor_id", actorRevoke)
}

func TestGrantPermission_AppIDDefaults(t *testing.T) {
	pool := editorPool(t)
	d := Deps{Pool: pool}

	// Omit app_id → defaults to "docs".
	since := maxOutboxID(t, pool)
	body := `{"user":"user:bob","relation":"editor","object":"folder:root"}`
	req := withActor(httptest.NewRequest(http.MethodPost, "/permissions", newBody(body)), actorDefault)
	rec := httptest.NewRecorder()
	grantPermission(d)(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	_, payload := outboxAfter(t, pool, since, actorDefault)
	assertField(t, payload, "app_id", "docs")
}

func TestGrantPermission_Validation(t *testing.T) {
	// Validation happens before any DB access, so no pool needed.
	d := Deps{}
	cases := []string{
		`{"user":"","relation":"viewer","object":"document:d1"}`,      // missing user
		`{"user":"alice","relation":"viewer","object":"document:d1"}`, // user not type:id
		`{"user":"user:alice","relation":"viewer","object":"d1"}`,     // object not type:id
		`{"user":"user:alice","relation":"","object":"document:d1"}`,  // missing relation
	}
	for _, c := range cases {
		req := withActor(httptest.NewRequest(http.MethodPost, "/permissions", newBody(c)), actorDefault)
		rec := httptest.NewRecorder()
		grantPermission(d)(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %s: status = %d, want 400", c, rec.Code)
		}
	}
}

func TestGrantPermission_NoActor_Is500(t *testing.T) {
	// Valid body but no claims in ctx → 500 (Authenticate should have
	// caught this; reaching the handler without claims is a wiring bug).
	d := Deps{}
	body := `{"user":"user:alice","relation":"viewer","object":"document:d1"}`
	req := httptest.NewRequest(http.MethodPost, "/permissions", newBody(body))
	rec := httptest.NewRecorder()
	grantPermission(d)(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
}

func newBody(s string) *strings.Reader { return strings.NewReader(s) }

func assertField(t *testing.T, payload map[string]any, key, want string) {
	t.Helper()
	got, ok := payload[key].(string)
	if !ok || got != want {
		t.Errorf("payload[%q] = %v, want %q", key, payload[key], want)
	}
}
