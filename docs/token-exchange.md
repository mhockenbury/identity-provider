# Token exchange (RFC 8693): delegation profile

`POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` lets a confidential client
act **on behalf of** a user: it presents the user's access token and receives a short-lived token for a
resource, with the user as `sub` and itself as the actor (`act.sub`).

First consumer: agentgate, the AI-agent authorization gateway. Each agent role is a confidential client
(`agent-planner`, `agent-coder`, ...); the orchestrator exchanges the user's token per agent, and the gateway
sees "agent X acting for user U", never the user's own token.

## Request

```
POST /token
Authorization: Basic base64(agent-coder:<secret>)
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<user access token>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&resource=agentgate
&scope=tools:read            (optional; defaults to the subject token's scope)
```

## Issued token

```json
{"sub": "<user id>", "aud": ["agentgate"], "scope": "tools:read",
 "client_id": "agent-coder", "act": {"sub": "agent-coder"}, "exp": "<≤ 5 min>", ...}
```

Response per RFC 8693 §2.2.1: `access_token`, `issued_token_type`, `token_type: Bearer`, `expires_in`, `scope`.
No refresh token.

## Rules (each is a test in `internal/oauth/exchange_test.go`)

| Rule | Why | Error |
|---|---|---|
| Client must be confidential and allowed the grant | The actor must authenticate | `unauthorized_client` |
| **The actor is the authenticated client**; `actor_token` is refused | The actor can't be asserted by a request parameter | `invalid_request` |
| `subject_token_type` must be access_token; only access tokens are issued | Narrow profile | `invalid_request` |
| Exactly one `resource`, registered for the actor (RFC 8707); `audience` refused | One audience per token | `invalid_target` |
| A registered resource `R` also covers sub-resources `R/<id>` (for the actor's allowlist and the subject's `aud`) | Lets an exchange bind a token to ONE instance, e.g. one agentgate run (`agentgate/<run>`), so a leaked token is useless at other runs. Narrowing only; `R-evil` or `other/x` are not covered | `invalid_target` / `invalid_grant` |
| Subject token valid (signature, issuer, time) | | `invalid_grant` |
| **Subject token not already delegated** (has no `act`) | No chained delegation: an agent can't launder authority through another agent | `invalid_grant` |
| Subject token's `aud` includes the requested resource | The user authorized access to *this* resource | `invalid_grant` |
| Subject token's `client_id` is on the actor's `exchange_subject_clients` | Explicit "who may act for whose users" policy | `invalid_grant` |
| Scopes ⊆ subject's scopes **and** ⊆ actor's allowed scopes | Exchange only narrows | `invalid_scope` |
| Lifetime = min(`EXCHANGED_TOKEN_TTL`, subject's remaining life), default 5 min | Delegated tokens never outlive the grant | `invalid_grant` if ≈ 0 |

## Kill switch
`idp sessions revoke <email> --client <id>` revokes the user's refresh tokens at that client **and** records
`session_revocations.revoked_before = now()`. Token exchange then refuses any subject token issued at or before
the cutoff (and fails closed if the lookup errors), so delegated access ends within one delegated-token lifetime
(+ the resource server's clock-skew leeway). Without the cutoff, an already-issued access token kept minting
delegated tokens until it expired (found by agentgate's attack eval). Re-login works: newer tokens pass.

## Data model

Migration `0005_token_exchange.sql` adds `clients.exchange_subject_clients TEXT[]` (default empty: a client
may exchange nothing until listed). `Client.CheckExchangeSubject` enforces it.

## Not in this profile (deliberately)
- `client_credentials` (agents act for users here, not as themselves).
- Nested `act` chains. The `Actor` type can represent them so verifiers parse them correctly, but this IdP
  refuses to issue them.
- Impersonation tokens (no `act`). Delegation is always explicit.
