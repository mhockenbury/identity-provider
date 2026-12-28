-- 0006_session_revocations.sql — kill switch for delegated access
--
-- Revoking refresh tokens alone leaves already-issued access tokens usable as
-- RFC 8693 subject_tokens until they expire (found by agentgate's attack eval:
-- agents kept minting delegated tokens for the cached access token's lifetime).
-- `idp sessions revoke` records revoked_before; token exchange rejects any
-- subject token issued at or before it, so delegated access ends within one
-- delegated-token lifetime. Re-login yields newer tokens and works normally.

CREATE TABLE IF NOT EXISTS session_revocations (
    user_id        UUID        NOT NULL,
    client_id      TEXT        NOT NULL,
    revoked_before TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, client_id)
);
