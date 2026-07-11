package consent_test

import (
	"slices"
	"testing"

	"github.com/mhockenbury/identity-provider/internal/consent"
)

func TestEffectiveScopes(t *testing.T) {
	cases := []struct {
		name      string
		requested []string
		isAdmin   bool
		want      []string
	}{
		{"non-admin drops admin", []string{"openid", "email", "admin"}, false, []string{"openid", "email"}},
		{"admin keeps admin", []string{"openid", "email", "admin"}, true, []string{"openid", "email", "admin"}},
		{"no admin requested, non-admin", []string{"openid", "email"}, false, []string{"openid", "email"}},
		{"empty", nil, false, []string{}},
		{"only admin, non-admin", []string{"admin"}, false, []string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := consent.EffectiveScopes(c.requested, c.isAdmin)
			if !slices.Equal(got, c.want) {
				t.Errorf("EffectiveScopes(%v, %v) = %v, want %v", c.requested, c.isAdmin, got, c.want)
			}
		})
	}
}

func TestDroppedScopes(t *testing.T) {
	if got := consent.DroppedScopes([]string{"openid", "admin"}, false); !slices.Equal(got, []string{"admin"}) {
		t.Errorf("non-admin dropped = %v, want [admin]", got)
	}
	if got := consent.DroppedScopes([]string{"openid", "admin"}, true); len(got) != 0 {
		t.Errorf("admin dropped = %v, want none", got)
	}
}
