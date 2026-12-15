package idempotency

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/db"
)

var ErrNotFound = errors.New("idempotency: key not found")

type Entry struct {
	Key        string
	StatusCode int
	Response   []byte
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

type Store interface {
	Get(ctx context.Context, q db.DBTX, key string) (*Entry, error)
	Store(ctx context.Context, q db.DBTX, e Entry) error
}

type PostgresStore struct{ ttl time.Duration }

func NewPostgresStore(ttl time.Duration) *PostgresStore {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &PostgresStore{ttl: ttl}
}

func (s *PostgresStore) Get(ctx context.Context, q db.DBTX, key string) (*Entry, error) {
	if key == "" {
		return nil, fmt.Errorf("idempotency: key is required")
	}
	var (
		e          Entry
		statusCode int
		response   []byte
		createdAt  time.Time
		expiresAt  time.Time
	)
	err := q.QueryRow(ctx, `
		SELECT key, status_code, response, created_at, expires_at
		FROM idempotency_keys
		WHERE key = $1 AND expires_at > now()
	`, key).Scan(&e.Key, &statusCode, &response, &createdAt, &expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("idempotency get: %w", err)
	}
	e.StatusCode = statusCode
	e.Response = response
	e.CreatedAt = createdAt
	e.ExpiresAt = expiresAt
	return &e, nil
}

func (s *PostgresStore) Store(ctx context.Context, q db.DBTX, e Entry) error {
	if e.Key == "" {
		return fmt.Errorf("idempotency: key is required")
	}
	if e.StatusCode == 0 {
		e.StatusCode = 200
	}
	if e.Response == nil {
		e.Response = []byte("{}")
	}
	expiresAt := time.Now().Add(s.ttl)
	_, err := q.Exec(ctx, `
		INSERT INTO idempotency_keys (key, status_code, response, expires_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (key) DO NOTHING
	`, e.Key, e.StatusCode, e.Response, expiresAt)
	if err != nil {
		return fmt.Errorf("idempotency store: %w", err)
	}
	return nil
}
