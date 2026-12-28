package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mhockenbury/identity-provider/internal/clients"
)

func cliTestStore(t *testing.T) (*clients.PostgresStore, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil || pool.Ping(ctx) != nil {
		t.Skip("postgres not reachable")
	}
	t.Cleanup(pool.Close)
	return clients.NewPostgresStore(pool), pool
}

func TestClientsCreate_ConfidentialPrintsSecretOnce(t *testing.T) {
	store, pool := cliTestStore(t)
	const id = "test-cli-agent"
	_, _ = pool.Exec(context.Background(), "DELETE FROM clients WHERE id = $1", id)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), "DELETE FROM clients WHERE id = $1", id) })

	var out bytes.Buffer
	err := runClientsCreate(context.Background(), store, []string{
		"--id", id, "--grant", "urn:ietf:params:oauth:grant-type:token-exchange",
		"--scope", "tools:read", "--resource", "agentgate", "--exchange-subject", "foreman",
	}, &out)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["client_id"] != id || got["client_secret"] == "" {
		t.Fatalf("stdout = %q (%v)", out.String(), err)
	}
	c, err := store.Authenticate(context.Background(), id, got["client_secret"])
	if err != nil {
		t.Fatalf("printed secret does not authenticate: %v", err)
	}
	if len(c.ExchangeSubjectClients) != 1 || c.ExchangeSubjectClients[0] != "foreman" || len(c.RedirectURIs) != 0 {
		t.Fatalf("client = %+v", c)
	}
	// Second create of the same id fails with a hint instead of overwriting.
	if err := runClientsCreate(context.Background(), store, []string{"--id", id, "--grant", "x"}, &out); err == nil {
		t.Fatal("duplicate create succeeded")
	}
}

func TestClientsCreate_RejectsPublicExchangeActor(t *testing.T) {
	store, _ := cliTestStore(t)
	err := runClientsCreate(context.Background(), store, []string{"--id", "x", "--public", "--grant", "a", "--exchange-subject", "foreman"}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("public exchange actor accepted")
	}
}
