#!/usr/bin/env bash
# Dev setup for agentgate/foreman (RFC 8693 delegation).
#
# Creates (idempotently):
#   foreman         public client: browser login (auth code + PKCE) on a fixed
#                   loopback redirect, refresh tokens, resource=agentgate
#   agent-planner   confidential, token-exchange only, scope tools:read
#   agent-coder     confidential, token-exchange only, scopes tools:read tools:write
#   agent-reviewer  confidential, token-exchange only, scope tools:read
# Each agent may exchange only tokens issued to `foreman`, only for `agentgate`.
#
# Prints {"agent-planner": "<secret>", ...} on stdout. Existing agent clients
# get a ROTATED secret (secrets are never stored in plaintext, so this is the
# only way to re-print one). Usage:
#   make -s dev-agentgate | foreman creds import
set -euo pipefail
IDP=${IDP:-./bin/idp}
EXCHANGE=urn:ietf:params:oauth:grant-type:token-exchange

exists() { "$IDP" clients list | awk 'NR>1 {print $1}' | grep -qx "$1"; }

if ! exists foreman; then
  "$IDP" clients create --id foreman --public \
    --redirect-uri http://127.0.0.1:47823/callback \
    --grant authorization_code --grant refresh_token \
    --scope openid --scope tools:read --scope tools:write \
    --resource agentgate >&2
else
  echo "foreman client exists" >&2
fi

agent() { # id scopes...
  local id=$1; shift
  local flags=()
  for s in "$@"; do flags+=(--scope "$s"); done
  if exists "$id"; then
    "$IDP" clients rotate-secret "$id"
  else
    "$IDP" clients create --id "$id" --grant "$EXCHANGE" "${flags[@]}" \
      --resource agentgate --exchange-subject foreman
  fi
}

{
  agent agent-planner tools:read
  agent agent-coder tools:read tools:write
  agent agent-reviewer tools:read
} | python3 -c '
import json, sys
out = {}
for line in sys.stdin:
    d = json.loads(line)
    out[d["client_id"]] = d["client_secret"]
print(json.dumps(out))
'
