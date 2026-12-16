-- 0005_token_exchange.sql — RFC 8693 token exchange (delegation)
--
-- exchange_subject_clients: which clients' access tokens this client may
-- present as a subject_token at /token (grant_type=token-exchange). The
-- authenticated client becomes the actor (`act.sub`) on the issued token,
-- so this list is the "who may act for whose users" policy. Empty means
-- the client may not exchange anything, even if the grant is allowed.

ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS exchange_subject_clients TEXT[] NOT NULL DEFAULT '{}';
