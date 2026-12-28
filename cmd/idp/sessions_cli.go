package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/mhockenbury/identity-provider/internal/tokens"
	"github.com/mhockenbury/identity-provider/internal/users"
)

// runSessions handles `idp sessions revoke <email> --client <id>`: the kill
// switch for a user's sessions at one client.
func runSessions(args []string) error {
	if len(args) < 1 || args[0] != "revoke" {
		return usageErr("sessions: usage: idp sessions revoke <email> --client <client-id>")
	}
	// Accept flags before or after the email (Go's flag package stops at the
	// first positional argument).
	fs := flag.NewFlagSet("sessions revoke", flag.ContinueOnError)
	client := fs.String("client", "", "client id (required)")
	var positional []string
	rest := args[1:]
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return usageErr(err.Error())
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(positional) != 1 || *client == "" {
		return usageErr("sessions revoke: need <email> and --client")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := openPool(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	u, err := users.NewPostgresStore(pool).GetByEmail(ctx, positional[0])
	if err != nil {
		return fmt.Errorf("lookup %q: %w", positional[0], err)
	}
	n, err := tokens.NewPostgresRefreshTokenStore(pool).RevokeForUser(ctx, u.ID, *client)
	if err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	fmt.Fprintf(os.Stdout, "revoked %d refresh token(s) for %s at %s; delegated access ends within one delegated-token lifetime\n", n, u.Email, *client)
	return nil
}
