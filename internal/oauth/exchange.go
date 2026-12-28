package oauth

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/mhockenbury/identity-provider/internal/clients"
	"github.com/mhockenbury/identity-provider/internal/tokens"
)

// RFC 8693 identifiers.
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange" // #nosec G101 -- RFC 8693 URN identifier, not a credential
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"   // #nosec G101 -- RFC 8693 URN identifier, not a credential
)

// SubjectTokenVerifier validates a subject_token presented for exchange:
// signature, issuer, and time bounds. Audience, client and scope policy are
// checked by the handler against the request.
type SubjectTokenVerifier interface {
	Verify(ctx context.Context, raw string) (*tokens.AccessClaims, error)
}

// RevocationChecker reports a user's session revocation cutoff at a client
// (the kill switch). Subject tokens issued at or before it are refused.
type RevocationChecker interface {
	RevokedBefore(ctx context.Context, userID uuid.UUID, clientID string) (time.Time, bool, error)
}

// handleTokenExchange implements a constrained RFC 8693 delegation profile:
//
//   - The authenticated confidential client is the actor. Its client_id
//     becomes act.sub. actor_token is refused: the actor is established by
//     client authentication, never by a request parameter.
//   - The subject_token must be an access token from this issuer, issued to
//     a client on the actor's ExchangeSubjectClients list, for the same
//     resource being requested, and not itself delegated (no chains).
//   - The result can only narrow: one resource, scopes a subset of both the
//     subject token's and the actor client's, lifetime no longer than the
//     subject token's remaining life or ExchangedTokenTTL.
//   - No refresh token is issued.
func handleTokenExchange(w http.ResponseWriter, r *http.Request, cfg TokenConfig, client clients.Client) {
	if err := client.CheckGrant(GrantTypeTokenExchange); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", err.Error())
		return
	}
	if client.IsPublic {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "token exchange requires a confidential client")
		return
	}
	if cfg.SubjectTokens == nil || cfg.ExchangedTokenTTL <= 0 {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "token exchange is not configured")
		return
	}

	form := r.PostForm
	subjectToken := form.Get("subject_token")
	switch {
	case subjectToken == "":
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "missing subject_token")
		return
	case form.Get("subject_token_type") != TokenTypeAccessToken:
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "subject_token_type must be "+TokenTypeAccessToken)
		return
	case form.Get("actor_token") != "" || form.Get("actor_token_type") != "":
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "actor_token is not supported; the authenticated client is the actor")
		return
	case form.Get("requested_token_type") != "" && form.Get("requested_token_type") != TokenTypeAccessToken:
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "only access tokens can be issued")
		return
	case len(form["audience"]) > 0:
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "use resource (RFC 8707), not audience")
		return
	case len(form["resource"]) != 1 || form.Get("resource") == "":
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "exactly one resource is required")
		return
	}
	resource := form.Get("resource")
	if !coversAny(client.Resources, resource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource not registered for this client: "+resource)
		return
	}

	subject, err := cfg.SubjectTokens.Verify(r.Context(), subjectToken)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "subject_token is invalid or expired")
		return
	}
	if cfg.Revocations != nil {
		uid, err := uuid.Parse(subject.Subject)
		if err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "subject_token has a malformed subject")
			return
		}
		cutoff, revoked, err := cfg.Revocations.RevokedBefore(r.Context(), uid, subject.ClientID)
		if err != nil {
			// Fail closed: if we can't tell whether the session was revoked, don't delegate.
			slog.ErrorContext(r.Context(), "token exchange: revocation lookup", "err", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
			return
		}
		if revoked && (subject.IssuedAt == nil || !subject.IssuedAt.Time.After(cutoff)) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "the user's session was revoked; sign in again")
			return
		}
	}
	if subject.Act != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "subject_token is already delegated; chained delegation is not supported")
		return
	}
	if !coversAny(subject.Audience, resource) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "subject_token was not issued for this resource")
		return
	}
	if err := client.CheckExchangeSubject(subject.ClientID); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}

	// Scopes: default to the subject's; any request must be a subset of the
	// subject's AND within the actor client's own allowance.
	subjectScopes := strings.Fields(subject.Scope)
	scopes := subjectScopes
	if raw := form.Get("scope"); raw != "" {
		scopes = strings.Fields(raw)
	}
	for _, s := range scopes {
		if !slices.Contains(subjectScopes, s) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_scope", "scope "+s+" exceeds the subject_token's scope")
			return
		}
	}
	if err := client.CheckScopes(scopes); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return
	}

	// Lifetime: never outlive the subject token.
	ttl := cfg.ExchangedTokenTTL
	if subject.ExpiresAt != nil {
		if remaining := time.Until(subject.ExpiresAt.Time); remaining < ttl {
			ttl = remaining.Truncate(time.Second)
		}
	}
	if ttl < time.Second {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "subject_token expires too soon to exchange")
		return
	}

	scope := strings.Join(scopes, " ")
	claims := tokens.AccessClaims{
		BaseClaims: tokens.BaseClaims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:  subject.Subject,
				Audience: jwt.ClaimStrings{resource},
			},
		},
		Scope:    scope,
		ClientID: client.ID,
		Act:      &tokens.Actor{Sub: client.ID},
	}
	accessToken, err := cfg.Signer.SignAccessToken(r.Context(), claims, ttl)
	if err != nil {
		slog.ErrorContext(r.Context(), "token: sign exchanged token", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	slog.InfoContext(r.Context(), "token exchange",
		"sub", subject.Subject, "actor", client.ID, "subject_client", subject.ClientID,
		"resource", resource, "scope", scope, "ttl_s", int(ttl.Seconds()))

	writeExchangeResponse(w, exchangeResponse{
		AccessToken:     accessToken,
		IssuedTokenType: TokenTypeAccessToken,
		TokenType:       "Bearer",
		ExpiresIn:       int64(ttl.Seconds()),
		Scope:           scope,
	})
}

// exchangeResponse is the RFC 8693 §2.2.1 success response.
type exchangeResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope,omitempty"`
}

func writeExchangeResponse(w http.ResponseWriter, resp exchangeResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	// #nosec G117 -- access_token is the RFC 8693 §2.2.1 response payload.
	_ = json.NewEncoder(w).Encode(resp)
}

// covers reports whether a grant for resource `granted` covers `requested`:
// the same resource, or a narrower sub-resource "granted/<anything>". This
// lets an exchange bind a token to one instance of a resource server (e.g.
// one agentgate run: "agentgate/<run-id>") so a token leaked from one run
// is useless at another. Exchange can only narrow; never the other way.
func covers(granted, requested string) bool {
	return requested == granted || strings.HasPrefix(requested, granted+"/")
}

func coversAny(granted []string, requested string) bool {
	for _, g := range granted {
		if covers(g, requested) {
			return true
		}
	}
	return false
}
