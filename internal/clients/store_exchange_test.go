package clients_test

import (
	"context"
	"errors"
	"testing"

	"github.com/mhockenbury/identity-provider/internal/clients"
)

func TestCreate_PersistsExchangeSubjectClients(t *testing.T) {
	pool := testPool(t)
	store := clients.NewPostgresStore(pool)
	const id = "test-agent-exchange"
	cleanClient(t, pool, id)
	t.Cleanup(func() { cleanClient(t, pool, id) })

	saved, secret, err := store.Create(context.Background(), clients.Client{
		ID:                     id,
		AllowedGrants:          []string{"urn:ietf:params:oauth:grant-type:token-exchange"},
		AllowedScopes:          []string{"tools:read"},
		Resources:              []string{"agentgate"},
		ExchangeSubjectClients: []string{"foreman"},
	})
	if err != nil || secret == "" {
		t.Fatalf("create: err=%v secret-empty=%v", err, secret == "")
	}
	if len(saved.ExchangeSubjectClients) != 1 || saved.ExchangeSubjectClients[0] != "foreman" {
		t.Fatalf("saved = %v", saved.ExchangeSubjectClients)
	}
	got, err := store.Authenticate(context.Background(), id, secret)
	if err != nil {
		t.Fatal(err)
	}
	if got.CheckExchangeSubject("foreman") != nil {
		t.Error("foreman should be exchangeable")
	}
}

func TestCreate_DefaultsExchangeSubjectClientsToEmpty(t *testing.T) {
	pool := testPool(t)
	store := clients.NewPostgresStore(pool)
	const id = "test-no-exchange"
	cleanClient(t, pool, id)
	t.Cleanup(func() { cleanClient(t, pool, id) })

	saved, _, err := store.Create(context.Background(), clients.Client{ID: id, AllowedGrants: []string{"authorization_code"}})
	if err != nil {
		t.Fatal(err)
	}
	if saved.ExchangeSubjectClients == nil || len(saved.ExchangeSubjectClients) != 0 {
		t.Fatalf("want empty (not nil) slice, got %#v", saved.ExchangeSubjectClients)
	}
}

func TestCheckExchangeSubject(t *testing.T) {
	c := clients.Client{ExchangeSubjectClients: []string{"foreman"}}
	for _, subj := range []string{"other", ""} {
		if err := c.CheckExchangeSubject(subj); !errors.Is(err, clients.ErrExchangeSubjectNotAllowed) {
			t.Errorf("CheckExchangeSubject(%q) err = %v", subj, err)
		}
	}
	if err := (clients.Client{}).CheckExchangeSubject("foreman"); err == nil {
		t.Error("client with no list must not exchange anything")
	}
}
