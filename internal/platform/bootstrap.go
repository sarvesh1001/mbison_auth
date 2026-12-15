
package platform

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bhavikachhabra/mbison-auth/internal/auth"
	"github.com/bhavikachhabra/mbison-auth/internal/crypto"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
)

type BootstrapConfig struct {
	Enabled  bool
	Username string
	FullName string
	Phone    string
	Password string
}

// EnsureBootstrapAdmin guarantees exactly one super_admin exists and returns
// its UUID. DevAuthenticator needs that UUID to populate Actor.AdminID so
// audit_log inserts don't fail on the platform_admin_id FK.
func EnsureBootstrapAdmin(
	ctx context.Context,
	dbClient *db.Client,
	cm *crypto.Manager,
	cfg BootstrapConfig,
) (uuid.UUID, error) {
	if !cfg.Enabled {
		return uuid.Nil, nil
	}

	// Fast path: someone already created a super_admin.
	var existing uuid.UUID
	err := dbClient.DBTX().QueryRow(ctx,
		`SELECT admin_id FROM platform_admin_users WHERE role_type = 4 LIMIT 1`,
	).Scan(&existing)

	if err == nil {
		// Backfill password only when no password is currently configured.
		if cfg.Password != "" {
			passHash, hErr := auth.HashPassword(cfg.Password)
			if hErr != nil {
				return uuid.Nil, fmt.Errorf("hash bootstrap password: %w", hErr)
			}

			_, updateErr := dbClient.DBTX().Exec(ctx, `
				UPDATE platform_admin_users
				SET password_hash = $2, password_updated_at = now()
				WHERE admin_id = $1 AND password_hash IS NULL
			`, existing, passHash)
			if updateErr != nil {
				return uuid.Nil, fmt.Errorf("backfill bootstrap password: %w", updateErr)
			}
		}

		return existing, nil
	}

	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fmt.Errorf("check existing super_admin: %w", err)
	}

	if cfg.Username == "" || cfg.Phone == "" {
		return uuid.Nil, fmt.Errorf("bootstrap: username and phone are required")
	}

	fullNameSealed, err := cm.Encrypt([]byte(cfg.FullName), "full_name")
	if err != nil {
		return uuid.Nil, fmt.Errorf("encrypt full_name: %w", err)
	}

	phoneSealed, err := cm.Encrypt([]byte(cfg.Phone), "phone")
	if err != nil {
		return uuid.Nil, fmt.Errorf("encrypt phone: %w", err)
	}

	phoneHash := cm.Hash([]byte(cfg.Phone))

	// Hash password only when supplied.
	var passwordHash *string
	if cfg.Password != "" {
		hash, hashErr := auth.HashPassword(cfg.Password)
		if hashErr != nil {
			return uuid.Nil, fmt.Errorf("hash bootstrap password: %w", hashErr)
		}
		passwordHash = &hash
	}

	var newID uuid.UUID
	err = dbClient.WithTx(ctx, func(tx pgx.Tx) error {
		var roleID uuid.UUID
		var roleType int

		err := tx.QueryRow(ctx,
			`SELECT admin_role_id, role_type FROM platform_admin_roles WHERE role_name = 'super_admin'`,
		).Scan(&roleID, &roleType)

		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("super_admin role not seeded — migration 0005 must run before bootstrap")
		}
		if err != nil {
			return fmt.Errorf("lookup super_admin role: %w", err)
		}

		return tx.QueryRow(ctx, `
			INSERT INTO platform_admin_users (
				username, full_name,
				full_name_encrypted, full_name_encrypted_dek, full_name_key_id,
				phone_hash, phone_encrypted, phone_encrypted_dek, phone_key_id,
				admin_role_id, role_type, is_active,
				password_hash, password_updated_at
			) VALUES (
				$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,true,
				$12::text,
				CASE WHEN $12::text IS NOT NULL THEN now() ELSE NULL END
			)
			RETURNING admin_id
		`,
			cfg.Username, cfg.FullName,
			fullNameSealed.Ciphertext, fullNameSealed.WrappedDEK, fullNameSealed.KeyID,
			phoneHash, phoneSealed.Ciphertext, phoneSealed.WrappedDEK, phoneSealed.KeyID,
			roleID, roleType,
			passwordHash,
		).Scan(&newID)
	})

	if err != nil {
		// Unique violation on the super_admin slot → another instance won.
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			if e := dbClient.DBTX().QueryRow(ctx,
				`SELECT admin_id FROM platform_admin_users WHERE role_type = 4 LIMIT 1`,
			).Scan(&existing); e == nil {
				return existing, nil
			}
		}

		return uuid.Nil, fmt.Errorf("insert bootstrap super_admin: %w", err)
	}

	return newID, nil
}
