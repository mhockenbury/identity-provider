package consent

import "slices"

// ScopeAdmin gates the admin API surface. Only is_admin users may be
// granted it; the consent flow silently drops it for everyone else.
const ScopeAdmin = "admin"

// EffectiveScopes returns the subset of requested scopes the user is
// actually eligible to be granted. Today that means dropping `admin`
// for non-admins; every other scope passes through.
//
// This is THE single source of truth for scope grantability, shared by
// /authorize (which must check consent + issue a code against the scopes
// it will really grant) and /consent (which stores them). Keeping the
// computation in one place is what prevents the consent loop: if
// /authorize demanded consent for a scope /consent will never store,
// approve would redirect back to /authorize, which re-prompts, forever.
func EffectiveScopes(requested []string, isAdmin bool) []string {
	if isAdmin {
		return requested
	}
	out := make([]string, 0, len(requested))
	for _, s := range requested {
		if s == ScopeAdmin {
			continue
		}
		out = append(out, s)
	}
	return out
}

// DroppedScopes reports the scopes that EffectiveScopes filtered out —
// useful for logging what was withheld and why.
func DroppedScopes(requested []string, isAdmin bool) []string {
	eff := EffectiveScopes(requested, isAdmin)
	dropped := make([]string, 0)
	for _, s := range requested {
		if !slices.Contains(eff, s) {
			dropped = append(dropped, s)
		}
	}
	return dropped
}
