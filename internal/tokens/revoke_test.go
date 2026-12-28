package tokens_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mhockenbury/identity-provider/internal/tokens"
)

func TestRevokeForUser_RevokesRefreshAndRecordsCutoff(t *testing.T) {
	pool := testPool(t)
	ctx := context.Background()
	userID, clientID := seedUserAndClient(t, pool)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM session_revocations WHERE user_id=$1`, userID) })
	store := tokens.NewPostgresRefreshTokenStore(pool)

	plain, _, err := store.Issue(ctx, userID, clientID, []string{"openid"}, "agentgate", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := store.RevokedBefore(ctx, userID, clientID); ok {
		t.Fatal("cutoff exists before any revocation")
	}
	before := time.Now().Add(-time.Second)
	n, err := store.RevokeForUser(ctx, userID, clientID)
	if err != nil || n != 1 {
		t.Fatalf("revoked %d, err %v", n, err)
	}
	cutoff, ok, err := store.RevokedBefore(ctx, userID, clientID)
	if err != nil || !ok || cutoff.Before(before) {
		t.Fatalf("cutoff=%v ok=%v err=%v", cutoff, ok, err)
	}
	if _, _, err := store.Rotate(ctx, plain, clientID, nil, time.Hour); !errors.Is(err, tokens.ErrRefreshRevoked) {
		t.Fatalf("rotate after revoke: %v", err)
	}
	// A second revocation moves the cutoff forward instead of failing.
	if _, err := store.RevokeForUser(ctx, userID, clientID); err != nil {
		t.Fatal(err)
	}
}
