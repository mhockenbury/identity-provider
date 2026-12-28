package tokens

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RevokeForUser is the kill switch for a user's sessions at one client: it
// revokes every live refresh token AND records revoked_before = now, so token
// exchange refuses subject tokens issued earlier (see RevokedBefore). Both
// happen in one transaction.
func (s *PostgresRefreshTokenStore) RevokeForUser(ctx context.Context, userID uuid.UUID, clientID string) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
        UPDATE refresh_tokens SET revoked_at = now()
        WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL`, userID, clientID)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `
        INSERT INTO session_revocations (user_id, client_id, revoked_before) VALUES ($1, $2, now())
        ON CONFLICT (user_id, client_id) DO UPDATE SET revoked_before = EXCLUDED.revoked_before`,
		userID, clientID); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), tx.Commit(ctx)
}

// RevokedBefore returns the user's revocation cutoff at a client, if any.
// Tokens issued at or before it must not be accepted as exchange subjects.
func (s *PostgresRefreshTokenStore) RevokedBefore(ctx context.Context, userID uuid.UUID, clientID string) (time.Time, bool, error) {
	var t time.Time
	err := s.pool.QueryRow(ctx, `SELECT revoked_before FROM session_revocations WHERE user_id = $1 AND client_id = $2`,
		userID, clientID).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return t, true, nil
}
