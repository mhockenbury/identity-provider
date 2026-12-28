package oauth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/mhockenbury/identity-provider/internal/clients"
	"github.com/mhockenbury/identity-provider/internal/oauth"
	"github.com/mhockenbury/identity-provider/internal/tokens"
)

// --- fakes for token exchange ---

// exClients authenticates by id + exact secret.
type exClients struct{ byID map[string]clients.Client }

func (f exClients) Authenticate(_ context.Context, id, secret string) (clients.Client, error) {
	c, ok := f.byID[id]
	if !ok {
		return clients.Client{}, clients.ErrNotFound
	}
	if c.IsPublic != (secret == "") || (!c.IsPublic && secret != "s3cret") {
		return clients.Client{}, errors.New("bad secret")
	}
	return c, nil
}

// exSigner records what it was asked to sign.
type exSigner struct {
	claims tokens.AccessClaims
	ttl    time.Duration
	calls  int
}

func (s *exSigner) SignAccessToken(_ context.Context, c tokens.AccessClaims, ttl time.Duration) (string, error) {
	s.claims, s.ttl = c, ttl
	s.calls++
	return "delegated.jwt", nil
}

func (s *exSigner) SignIDToken(context.Context, tokens.IDClaims, time.Duration) (string, error) {
	return "", errors.New("unexpected id token")
}

// exVerifier maps raw subject tokens to claims.
type exVerifier map[string]*tokens.AccessClaims

func (v exVerifier) Verify(_ context.Context, raw string) (*tokens.AccessClaims, error) {
	if c, ok := v[raw]; ok {
		return c, nil
	}
	return nil, tokens.ErrInvalidToken
}

func userToken(clientID, aud, scope string, exp time.Duration, act *tokens.Actor) *tokens.AccessClaims {
	return &tokens.AccessClaims{
		BaseClaims: tokens.BaseClaims{RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user-123",
			Audience:  jwt.ClaimStrings{aud},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(exp)),
		}},
		Scope:    scope,
		ClientID: clientID,
		Act:      act,
	}
}

type exFixture struct {
	cfg    oauth.TokenConfig
	signer *exSigner
}

func newExFixture() *exFixture {
	signer := &exSigner{}
	agent := clients.Client{
		ID:                     "agent-coder",
		AllowedGrants:          []string{oauth.GrantTypeTokenExchange},
		AllowedScopes:          []string{"tools:read", "tools:write"},
		Resources:              []string{"agentgate"},
		ExchangeSubjectClients: []string{"foreman"},
	}
	noGrant := agent
	noGrant.ID, noGrant.AllowedGrants = "agent-nogrant", []string{"authorization_code"}
	public := agent
	public.ID, public.IsPublic = "agent-public", true

	return &exFixture{
		signer: signer,
		cfg: oauth.TokenConfig{
			Clients: exClients{byID: map[string]clients.Client{
				agent.ID: agent, noGrant.ID: noGrant, public.ID: public,
			}},
			Signer:            signer,
			ExchangedTokenTTL: 5 * time.Minute,
			SubjectTokens: exVerifier{
				"user-tok":         userToken("foreman", "agentgate", "tools:read tools:write", time.Hour, nil),
				"user-tok-other":   userToken("some-spa", "agentgate", "tools:read", time.Hour, nil),
				"user-tok-docs":    userToken("foreman", "docs-api", "tools:read", time.Hour, nil),
				"user-tok-soon":    userToken("foreman", "agentgate", "tools:read", 90*time.Second, nil),
				"user-tok-expired": userToken("foreman", "agentgate", "tools:read", 0, nil),
				"delegated-tok":    userToken("foreman", "agentgate", "tools:read", time.Hour, &tokens.Actor{Sub: "agent-planner"}),
				"user-tok-admin":   userToken("foreman", "agentgate", "tools:read admin", time.Hour, nil),
			},
		},
	}
}

func baseForm() url.Values {
	return url.Values{
		"grant_type":         {oauth.GrantTypeTokenExchange},
		"subject_token":      {"user-tok"},
		"subject_token_type": {oauth.TokenTypeAccessToken},
		"resource":           {"agentgate"},
	}
}

func (f *exFixture) post(t *testing.T, clientID string, form url.Values) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	secret := "s3cret"
	if clientID == "agent-public" {
		secret = ""
	}
	if secret != "" {
		req.SetBasicAuth(clientID, secret)
	} else {
		form.Set("client_id", clientID)
		req = httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	rec := httptest.NewRecorder()
	oauth.Token(f.cfg)(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec, body
}

// --- tests ---

func TestTokenExchange_HappyPathDelegates(t *testing.T) {
	f := newExFixture()
	rec, body := f.post(t, "agent-coder", baseForm())
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %v", rec.Code, body)
	}
	if body["issued_token_type"] != oauth.TokenTypeAccessToken || body["token_type"] != "Bearer" {
		t.Fatalf("response = %v", body)
	}
	if _, has := body["refresh_token"]; has {
		t.Fatal("exchange must not issue a refresh token")
	}
	c := f.signer.claims
	if c.Subject != "user-123" {
		t.Errorf("sub = %q, want the user", c.Subject)
	}
	if c.Act == nil || c.Act.Sub != "agent-coder" || c.Act.Act != nil {
		t.Errorf("act = %+v, want {sub: agent-coder}", c.Act)
	}
	if len(c.Audience) != 1 || c.Audience[0] != "agentgate" {
		t.Errorf("aud = %v", c.Audience)
	}
	if c.Scope != "tools:read tools:write" || c.ClientID != "agent-coder" {
		t.Errorf("scope=%q client_id=%q", c.Scope, c.ClientID)
	}
	if f.signer.ttl != 5*time.Minute {
		t.Errorf("ttl = %v, want the 5m cap", f.signer.ttl)
	}
}

func TestTokenExchange_ScopeDownscopeAllowed(t *testing.T) {
	f := newExFixture()
	form := baseForm()
	form.Set("scope", "tools:read")
	if rec, body := f.post(t, "agent-coder", form); rec.Code != http.StatusOK || body["scope"] != "tools:read" {
		t.Fatalf("status %d body %v", rec.Code, body)
	}
}

func TestTokenExchange_TTLNeverOutlivesSubject(t *testing.T) {
	f := newExFixture()
	form := baseForm()
	form.Set("subject_token", "user-tok-soon")
	if rec, body := f.post(t, "agent-coder", form); rec.Code != http.StatusOK {
		t.Fatalf("status %d body %v", rec.Code, body)
	}
	if f.signer.ttl > 90*time.Second || f.signer.ttl < 80*time.Second {
		t.Fatalf("ttl = %v, want ≈ subject's remaining 90s", f.signer.ttl)
	}
}

func TestTokenExchange_NarrowsToSubResource(t *testing.T) {
	f := newExFixture()
	form := baseForm()
	form.Set("resource", "agentgate/run-123")
	if rec, body := f.post(t, "agent-coder", form); rec.Code != http.StatusOK {
		t.Fatalf("status %d body %v", rec.Code, body)
	}
	if aud := f.signer.claims.Audience; len(aud) != 1 || aud[0] != "agentgate/run-123" {
		t.Fatalf("aud = %v, want the run-bound sub-resource", aud)
	}
}

func TestTokenExchange_Rejections(t *testing.T) {
	cases := []struct {
		name    string
		client  string
		mutate  func(url.Values)
		status  int
		errCode string
	}{
		{"grant not allowed", "agent-nogrant", nil, 400, "unauthorized_client"},
		{"public client", "agent-public", nil, 400, "unauthorized_client"},
		{"missing subject_token", "agent-coder", func(v url.Values) { v.Del("subject_token") }, 400, "invalid_request"},
		{"wrong subject_token_type", "agent-coder", func(v url.Values) { v.Set("subject_token_type", "urn:ietf:params:oauth:token-type:id_token") }, 400, "invalid_request"},
		{"actor_token supplied", "agent-coder", func(v url.Values) { v.Set("actor_token", "x"); v.Set("actor_token_type", oauth.TokenTypeAccessToken) }, 400, "invalid_request"},
		{"refresh token requested", "agent-coder", func(v url.Values) { v.Set("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token") }, 400, "invalid_request"},
		{"audience param", "agent-coder", func(v url.Values) { v.Set("audience", "agentgate") }, 400, "invalid_request"},
		{"no resource", "agent-coder", func(v url.Values) { v.Del("resource") }, 400, "invalid_target"},
		{"two resources", "agent-coder", func(v url.Values) { v.Add("resource", "docs-api") }, 400, "invalid_target"},
		{"resource not registered for actor", "agent-coder", func(v url.Values) { v.Set("resource", "idp-admin") }, 400, "invalid_target"},
		{"lookalike prefix is not a sub-resource", "agent-coder", func(v url.Values) { v.Set("resource", "agentgate-evil") }, 400, "invalid_target"},
		{"sub-resource of another resource", "agent-coder", func(v url.Values) { v.Set("resource", "docs-api/x") }, 400, "invalid_target"},
		{"subject token invalid", "agent-coder", func(v url.Values) { v.Set("subject_token", "forged") }, 400, "invalid_grant"},
		{"subject already delegated (no chains)", "agent-coder", func(v url.Values) { v.Set("subject_token", "delegated-tok") }, 400, "invalid_grant"},
		{"subject for another resource", "agent-coder", func(v url.Values) { v.Set("subject_token", "user-tok-docs") }, 400, "invalid_grant"},
		{"subject client not delegable", "agent-coder", func(v url.Values) { v.Set("subject_token", "user-tok-other") }, 400, "invalid_grant"},
		{"subject expiring now", "agent-coder", func(v url.Values) { v.Set("subject_token", "user-tok-expired") }, 400, "invalid_grant"},
		{"scope escalation beyond subject", "agent-coder", func(v url.Values) { v.Set("scope", "tools:read tools:admin") }, 400, "invalid_scope"},
		{"scope outside actor allowance", "agent-coder", func(v url.Values) { v.Set("subject_token", "user-tok-admin"); v.Set("scope", "admin") }, 400, "invalid_scope"},
		{"default scope outside actor allowance", "agent-coder", func(v url.Values) { v.Set("subject_token", "user-tok-admin") }, 400, "invalid_scope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newExFixture()
			form := baseForm()
			if tc.mutate != nil {
				tc.mutate(form)
			}
			rec, body := f.post(t, tc.client, form)
			if rec.Code != tc.status || body["error"] != tc.errCode {
				t.Fatalf("status %d error %v (%v), want %d %s", rec.Code, body["error"], body["error_description"], tc.status, tc.errCode)
			}
			if f.signer.calls != 0 {
				t.Fatal("a token was signed for a rejected exchange")
			}
		})
	}
}

func TestTokenExchange_DisabledWhenNotConfigured(t *testing.T) {
	f := newExFixture()
	f.cfg.SubjectTokens = nil
	if rec, body := f.post(t, "agent-coder", baseForm()); rec.Code != 400 || body["error"] != "unsupported_grant_type" {
		t.Fatalf("status %d body %v", rec.Code, body)
	}
}

// exRevocations is a fake kill-switch store.
type exRevocations struct {
	cutoff time.Time
	err    error
}

func (r exRevocations) RevokedBefore(context.Context, uuid.UUID, string) (time.Time, bool, error) {
	return r.cutoff, !r.cutoff.IsZero(), r.err
}

func TestTokenExchange_KillSwitch(t *testing.T) {
	const uid = "6f1c1b8e-2f7a-4c1e-9a9e-3c2d1b0a9f8e"
	issued := time.Now().Add(-time.Minute)
	subj := userToken("foreman", "agentgate", "tools:read", time.Hour, nil)
	subj.Subject = uid
	subj.IssuedAt = jwt.NewNumericDate(issued)

	cases := []struct {
		name   string
		rev    exRevocations
		status int
		code   string
	}{
		{"no revocation", exRevocations{}, 200, ""},
		{"revoked after the token was issued", exRevocations{cutoff: issued.Add(time.Second)}, 400, "invalid_grant"},
		{"revoked before the token was issued (re-login)", exRevocations{cutoff: issued.Add(-time.Hour)}, 200, ""},
		{"lookup failure fails closed", exRevocations{err: errors.New("db down")}, 500, "server_error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newExFixture()
			f.cfg.SubjectTokens.(exVerifier)["uuid-tok"] = subj
			f.cfg.Revocations = tc.rev
			form := baseForm()
			form.Set("subject_token", "uuid-tok")
			rec, body := f.post(t, "agent-coder", form)
			if rec.Code != tc.status || (tc.code != "" && body["error"] != tc.code) {
				t.Fatalf("status %d body %v", rec.Code, body)
			}
		})
	}
}
