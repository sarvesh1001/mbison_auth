package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/auth"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
)

// Observer receives lightweight audit notifications for monitoring.
// Implementations must not perform database queries.
type Observer interface {
	OnAuditLogged(action, entityType string)
}

// Service is the write path (used by other domains to record audit events)
// and the query path (used by the HTTP handler).
type Service struct {
	db   *db.Client
	repo Repository
	log  *slog.Logger
	obs  Observer
}

func NewService(dbClient *db.Client, repo Repository) *Service {
	return &Service{
		db:   dbClient,
		repo: repo,
		log:  slog.Default(),
	}
}

// SetLogger configures the structured logger used for audit monitoring.
// A nil logger is ignored.
func (s *Service) SetLogger(logger *slog.Logger) {
	if s == nil || logger == nil {
		return
	}

	s.log = logger
}

// SetObserver configures the monitoring observer, such as Prometheus metrics.
func (s *Service) SetObserver(observer Observer) {
	if s == nil {
		return
	}

	s.obs = observer
}

// ============================================================
// Write path — used by other services inside their transaction
// ============================================================

// Entry is the shape other services fill in when recording audit events.
// Actor is mandatory — every audit row must be attributable.
type Entry struct {
	Action     string
	EntityType string
	EntityID   string
	CompanyID  *int64
	Actor      auth.Actor
	Before     []byte
	After      []byte
	DeviceID   string
	IPAddress  string
	UserAgent  string
}

// Log writes one audit row inside the caller's transaction. Called from
// business services — the audit row commits or rolls back with the
// business row, guaranteeing no successful business op without an audit
// trail.
//
// Monitoring events are emitted after the repository insert succeeds.
// They are lightweight mirrors and are not part of the database transaction.
func (s *Service) Log(ctx context.Context, tx pgx.Tx, e Entry) error {
	if e.Action == "" || e.EntityType == "" {
		return fmt.Errorf("audit: action and entity_type required")
	}

	if s == nil {
		return fmt.Errorf("audit: nil service")
	}

	row := &Log{
		CompanyID:  e.CompanyID,
		Action:     e.Action,
		EntityType: e.EntityType,
	}

	if e.EntityID != "" {
		row.EntityID = &e.EntityID
	}

	if e.DeviceID != "" {
		row.DeviceID = &e.DeviceID
	}

	if e.IPAddress != "" {
		row.IPAddress = &e.IPAddress
	}

	if e.UserAgent != "" {
		row.UserAgent = &e.UserAgent
	}

	if len(e.Before) > 0 {
		rm := json.RawMessage(e.Before)
		row.BeforeJSON = &rm
	}

	if len(e.After) > 0 {
		rm := json.RawMessage(e.After)
		row.AfterJSON = &rm
	}

	var (
		actorKind string
		actorID   uuid.UUID
	)

	switch e.Actor.Kind {
	case auth.ActorKindPlatformAdmin:
		id := e.Actor.AdminID
		row.PlatformAdminID = &id
		actorKind = "platform_admin"
		actorID = id

	case auth.ActorKindCompanyUser:
		id := e.Actor.UserID
		row.CompanyUserID = &id
		actorKind = "company_user"
		actorID = id

	default:
		return fmt.Errorf("audit: unknown actor kind %d", e.Actor.Kind)
	}

	if err := s.repo.Insert(ctx, tx, row); err != nil {
		return err
	}

	// Prometheus counter: only bounded labels are used.
	if s.obs != nil {
		s.obs.OnAuditLogged(e.Action, e.EntityType)
	}

	// Loki structured event:
	// Deliberately exclude BeforeJSON, AfterJSON and UserAgent.
	// These may contain sensitive information.
	logger := s.log
	if logger == nil {
		logger = slog.Default()
	}

	attrs := []any{
		"action", e.Action,
		"entity_type", e.EntityType,
		"actor_kind", actorKind,
		"actor_id", actorID.String(),
	}

	if e.EntityID != "" {
		attrs = append(attrs, "entity_id", e.EntityID)
	}

	if e.CompanyID != nil {
		attrs = append(attrs, "company_id", *e.CompanyID)
	}

	if e.DeviceID != "" {
		attrs = append(attrs, "device_id", e.DeviceID)
	}

	if e.IPAddress != "" {
		attrs = append(attrs, "ip_address", e.IPAddress)
	}

	logger.InfoContext(ctx, "audit_event", attrs...)

	return nil
}

// LogStandalone opens its own tx — for events NOT tied to a business
// transaction (login success, failed auth). Use Log inside business
// transactions instead.
func (s *Service) LogStandalone(ctx context.Context, e Entry) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("audit: database client is nil")
	}

	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		return s.Log(ctx, tx, e)
	})
}

// ============================================================
// Query path — used by the HTTP handler
// ============================================================

func (s *Service) GetByID(ctx context.Context, id int64) (*Log, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("audit: database client is nil")
	}

	return s.repo.GetByID(ctx, s.db.DBTX(), id)
}

func (s *Service) List(ctx context.Context, f ListFilter) ([]*Log, int64, error) {
	if s == nil || s.db == nil {
		return nil, 0, fmt.Errorf("audit: database client is nil")
	}

	return s.repo.List(ctx, s.db.DBTX(), f)
}
