package db

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bhavikachhabra/mbison-auth/internal/config"
)

// ============================================================
// DBTX — the subset of methods shared by *pgxpool.Pool and pgx.Tx
// ============================================================
//
// Repository methods accept a DBTX as their first argument so they can
// run either directly on the pool (auto-commit) or inside an active
// transaction without two method variants.
//
// Both *pgxpool.Pool and pgx.Tx satisfy DBTX.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Compile-time guarantees.
var (
	_ DBTX = (*pgxpool.Pool)(nil)
	_ DBTX = (pgx.Tx)(nil)
)

// TxFunc is the function signature accepted by WithTx.
// A non-nil error rolls back; nil commits.
type TxFunc func(tx pgx.Tx) error

// defaultReadTimeout is the fallback read-query deadline when
// DB_STATEMENT_TIMEOUT is not configured.
const defaultReadTimeout = 5 * time.Second

// ============================================================
// Client — the single entry point for database access
// ============================================================

type Client struct {
	pool     *pgxpool.Pool
	readPool *pgxpool.Pool // nil when no read replica is configured
	cfg      config.DBConfig
	log      *slog.Logger
}

// NewClient parses config, opens the pool, verifies connectivity, and
// returns a ready-to-use client. Any error here is fatal — the process
// should not start without a working DB.
//
// If cfg.ReadHost is set, a second pool is opened against the read
// replica and verified before returning. Any failure there closes the
// primary pool and fails startup too — a half-configured replica is a
// silent correctness bug (reads silently falling back to primary) that
// is much cheaper to catch here than in production.
//
// NOTE: statement_timeout is NOT sent as a startup parameter. PgBouncer
// in transaction mode rejects it (SQLSTATE 08P01, "unsupported startup
// parameter") because connections are shared between clients. Instead,
// Postgres server-level config (docker-compose: -c statement_timeout=30000)
// provides the default. For stricter per-query timeouts, use
// `SET LOCAL statement_timeout = '5s'` inside a transaction, or wrap
// read queries with WithReadTimeout.
func NewClient(ctx context.Context, cfg config.DBConfig, log *slog.Logger) (*Client, error) {
	pgxCfg, err := pgxpool.ParseConfig(cfg.DSN())
	if err != nil {
		return nil, fmt.Errorf("parse db config: %w", err)
	}

	pgxCfg.MaxConns = cfg.MaxConns
	pgxCfg.MinConns = cfg.MinConns
	pgxCfg.MaxConnLifetime = cfg.MaxConnLifetime
	pgxCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
	pgxCfg.HealthCheckPeriod = cfg.HealthCheckPeriod
	pgxCfg.ConnConfig.ConnectTimeout = cfg.ConnectTimeout

	// PgBouncer supports application_name (special-cased by the driver).
	pgxCfg.ConnConfig.RuntimeParams["application_name"] = "mr-store-api"
	// PgBouncer transaction pooling: avoid named server-side prepared statements
	// while keeping 1-roundtrip binary protocol execution.
	pgxCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe

	pool, err := pgxpool.NewWithConfig(ctx, pgxCfg)
	if err != nil {
		return nil, fmt.Errorf("create pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping db: %w", err)
	}

	log.Info("database pool ready",
		"host", cfg.Host,
		"port", cfg.Port,
		"db", cfg.Name,
		"max_conns", cfg.MaxConns,
		"statement_timeout_ms", cfg.StatementTimeout.Milliseconds(),
	)

	// ------------------------------------------------------------
	// Optional read replica
	// ------------------------------------------------------------
	var readPool *pgxpool.Pool
	if cfg.ReadHost != "" {
		readPgxCfg, err := pgxpool.ParseConfig(cfg.ReadDSN())
		if err != nil {
			pool.Close()
			return nil, fmt.Errorf("parse read db config: %w", err)
		}
		readPgxCfg.MaxConns = cfg.MaxConns
		readPgxCfg.MinConns = cfg.MinConns
		readPgxCfg.MaxConnLifetime = cfg.MaxConnLifetime
		readPgxCfg.MaxConnIdleTime = cfg.MaxConnIdleTime
		readPgxCfg.HealthCheckPeriod = cfg.HealthCheckPeriod
		readPgxCfg.ConnConfig.ConnectTimeout = cfg.ConnectTimeout

		// Distinct application_name so replica-side pg_stat_activity
		// clearly separates read traffic from write traffic.
		readPgxCfg.ConnConfig.RuntimeParams["application_name"] = "mr-store-api-read"
		readPgxCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe

		readPool, err = pgxpool.NewWithConfig(ctx, readPgxCfg)
		if err != nil {
			pool.Close()
			return nil, fmt.Errorf("create read pool: %w", err)
		}

		readPingCtx, readCancel := context.WithTimeout(ctx, 5*time.Second)
		defer readCancel()
		if err := readPool.Ping(readPingCtx); err != nil {
			readPool.Close()
			pool.Close()
			return nil, fmt.Errorf("ping read db: %w", err)
		}

		log.Info("read replica pool ready",
			"host", cfg.ReadHost,
			"port", readPgxCfg.ConnConfig.Port,
			"max_conns", cfg.MaxConns,
		)
	}

	return &Client{pool: pool, readPool: readPool, cfg: cfg, log: log}, nil
}

// ============================================================
// Accessors
// ============================================================

// Pool returns the underlying pgxpool.Pool for callers that need
// the full API (Acquire, CopyFrom, SendBatch, etc.). Most code should
// use DBTX-typed repository methods or WithTx.
func (c *Client) Pool() *pgxpool.Pool { return c.pool }

// DBTX returns the primary pool as a DBTX for repository calls that run
// outside a transaction. Always hits the primary — use ReadDBTX for
// replica-eligible reads.
func (c *Client) DBTX() DBTX { return c.pool }

// ReadPool returns the read-replica pool, or nil when no replica is
// configured. Exposed for callers that need the full pgxpool API
// (Acquire, CopyFrom, SendBatch).
func (c *Client) ReadPool() *pgxpool.Pool { return c.readPool }

// ReadDBTX returns the read-replica pool if configured, otherwise the
// primary pool. Safe to call unconditionally: repositories that receive
// this handle behave identically with or without a replica.
//
// Only pass ReadDBTX to queries where read-after-write staleness is
// acceptable (catalog reads, listings, reports). Anything that must
// observe its own writes must use DBTX / WithTx.
func (c *Client) ReadDBTX() DBTX {
	if c.readPool != nil {
		return c.readPool
	}
	return c.pool
}

// Stats returns a snapshot of primary pool stats. Use for metrics/logging.
func (c *Client) Stats() *pgxpool.Stat { return c.pool.Stat() }

// ReadStats returns a snapshot of read-replica pool stats, or nil when
// no replica is configured.
func (c *Client) ReadStats() *pgxpool.Stat {
	if c.readPool == nil {
		return nil
	}
	return c.readPool.Stat()
}

// ============================================================
// Query timeout
// ============================================================

// WithReadTimeout derives a context bounded by DB_STATEMENT_TIMEOUT
// (default 5s) for read-replica queries. The primary relies on
// server-side statement_timeout, but replica queries benefit from a
// client-side deadline too: it guarantees the HTTP handler returns even
// if the replica is lagging, blocked on a long WAL replay, or the
// connection is stuck behind a slow network hop.
//
// Usage:
//
//	qctx, cancel := client.WithReadTimeout(ctx)
//	defer cancel()
//	rows, err := repo.ListProducts(qctx, client.ReadDBTX(), params)
func (c *Client) WithReadTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	d := c.cfg.StatementTimeout
	if d <= 0 {
		d = defaultReadTimeout
	}
	return context.WithTimeout(ctx, d)
}

// ============================================================
// Health check
// ============================================================
//
// Two-level check per pool: Ping (connection-level) and SELECT 1 (query
// path, proving PgBouncer routing works end-to-end). When a read replica
// is configured it is checked as well — a dead replica should surface in
// /health, not as slow requests.
func (c *Client) HealthCheck(ctx context.Context) error {
	if c.pool == nil {
		return fmt.Errorf("db client not initialized")
	}
	if err := checkPool(ctx, c.pool); err != nil {
		return fmt.Errorf("db health: %w", err)
	}
	if c.readPool != nil {
		if err := checkPool(ctx, c.readPool); err != nil {
			return fmt.Errorf("read db health: %w", err)
		}
	}
	return nil
}

func checkPool(ctx context.Context, p *pgxpool.Pool) error {
	if err := p.Ping(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	var one int
	if err := p.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		return fmt.Errorf("query health: %w", err)
	}
	if one != 1 {
		return fmt.Errorf("query health: unexpected result %d", one)
	}
	return nil
}

// ============================================================
// Close
// ============================================================

// Close releases the read and primary pools. Safe to call multiple
// times — pgxpool.Close is idempotent.
func (c *Client) Close() {
	if c.readPool != nil {
		c.readPool.Close()
	}
	if c.pool != nil {
		c.pool.Close()
		c.log.Info("database pool closed")
	}
}

// ============================================================
// WithTx — the transaction helper
// ============================================================
//
// Runs fn inside a database transaction. Behaviour:
//   - nil from fn       → commit
//   - error from fn     → rollback, original error returned
//   - panic in fn       → rollback, then re-panic
//   - commit error      → returned wrapped
//
// Do NOT nest WithTx. Compose services by passing pgx.Tx explicitly
// to inner service methods that need to participate in the same tx.
//
// Usage:
//
//	err := client.WithTx(ctx, func(tx pgx.Tx) error {
//	    if err := repo.CreateCompany(ctx, tx, c); err != nil { return err }
//	    if err := repo.CreateSettings(ctx, tx, s); err != nil { return err }
//	    return nil
//	})
func (c *Client) WithTx(ctx context.Context, fn TxFunc) (err error) {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}

	defer func() {
		// Panic path: roll back, then re-panic so the caller sees the panic.
		if r := recover(); r != nil {
			if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
				c.log.Error("tx rollback after panic failed", "err", rbErr)
			}
			panic(r)
		}
		// Error path: fn returned an error → roll back.
		if err != nil {
			if rbErr := tx.Rollback(ctx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
				c.log.Error("tx rollback failed", "err", rbErr)
			}
		}
	}()

	if err = fn(tx); err != nil {
		return err
	}

	if err = tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit tx: %w", err)
	}
	return nil
}