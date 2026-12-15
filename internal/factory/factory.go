
package factory

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/bhavikachhabra/mbison-auth/internal/audit"
	"github.com/bhavikachhabra/mbison-auth/internal/auth"
	"github.com/bhavikachhabra/mbison-auth/internal/config"
	"github.com/bhavikachhabra/mbison-auth/internal/crypto"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
	"github.com/bhavikachhabra/mbison-auth/internal/idempotency"
	"github.com/bhavikachhabra/mbison-auth/internal/identity"
	"github.com/bhavikachhabra/mbison-auth/internal/obs"
	"github.com/bhavikachhabra/mbison-auth/internal/platform"
)

type Factory struct {
	cfg              *config.Config
	log              *slog.Logger
	db               *db.Client
	metrics          *obs.Metrics
	cryptoMgr        *crypto.Manager
	jwtSvc           *auth.JWTService
	bootstrapAdminID uuid.UUID

	auditRepo       *audit.Repository
	auditSvc        *audit.Service
	idemStore       idempotency.Store
	deviceRepo      *auth.DeviceRepository
	claimsProvider  auth.AppClaimsProvider
	sessionSvc      *auth.SessionService
	passSvc         *auth.PasswordService
	authHdlr        *auth.Handler
	adminRepo       *platform.AdminRepository
	adminSvc        *platform.AdminService
	adminHdlr       *platform.AdminHandler
	platformDevHdlr *platform.DeviceHandler
	identitySvc     *identity.Service
	identityHdlr    *identity.Handler
	auditHdlr *audit.Handler
	routerOnce sync.Once
	router     chi.Router
}

func New(ctx context.Context) (*Factory, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}

	log := slog.Default()

	dbClient, err := db.NewClient(ctx, cfg.DB, log)
	if err != nil {
		return nil, fmt.Errorf("db client: %w", err)
	}

	cm, err := crypto.NewManager(
		cfg.Encryption.MasterKey,
		cfg.Encryption.HMACKey,
		uuid.MustParse(cfg.Encryption.KeyID),
	)
	if err != nil {
		dbClient.Close()
		return nil, fmt.Errorf("crypto manager: %w", err)
	}

	bootstrapID, err := platform.EnsureBootstrapAdmin(ctx, dbClient, cm, platform.BootstrapConfig{
		Enabled:  os.Getenv("BOOTSTRAP_ADMIN_ENABLED") != "false",
		Username: envOr("BOOTSTRAP_ADMIN_USERNAME", "superadmin"),
		FullName: envOr("BOOTSTRAP_ADMIN_FULL_NAME", "Platform Administrator"),
		Phone:    envOr("BOOTSTRAP_ADMIN_PHONE", "+917206583437"),
		Password: envOr("BOOTSTRAP_ADMIN_PASSWORD", "ChangeMe123!"),
	})
	if err != nil && cfg.IsProduction() {
		dbClient.Close()
		return nil, err
	}

	return &Factory{
		cfg: cfg, log: log, db: dbClient, cryptoMgr: cm, bootstrapAdminID: bootstrapID,
	}, nil
}

func (f *Factory) Close()                          { f.db.Close() }
func (f *Factory) Health(ctx context.Context) error { return f.db.HealthCheck(ctx) }
func (f *Factory) Config() *config.Config          { return f.cfg }
func (f *Factory) Logger() *slog.Logger            { return f.log }
func (f *Factory) DB() *db.Client                  { return f.db }
func (f *Factory) BootstrapAdminID() uuid.UUID     { return f.bootstrapAdminID }

func (f *Factory) Metrics() *obs.Metrics {
	if f.metrics == nil {
		f.metrics = obs.NewMetrics(f.db)
	}
	return f.metrics
}

func (f *Factory) AuditService() *audit.Service {
	if f.auditSvc == nil {
		r := audit.NewPostgresRepository()
		f.auditRepo = &r
		f.auditSvc = audit.NewService(f.db, *f.auditRepo)
		f.auditSvc.SetLogger(f.log)
	}
	return f.auditSvc
}

func (f *Factory) IdempotencyStore() idempotency.Store {
	if f.idemStore == nil {
		f.idemStore = idempotency.NewPostgresStore(24 * time.Hour)
	}
	return f.idemStore
}

func (f *Factory) JWTService() *auth.JWTService {
	if f.jwtSvc == nil {
		svc, err := auth.NewJWTService(
			f.cfg.JWT.Secret,
			f.cfg.JWT.AccessTTL,
			f.cfg.JWT.RefreshTTL,
			f.cfg.JWT.DefaultIssuer,
			f.cfg.JWT.StoreIssuer,
			f.cfg.JWT.AllowedIssuers,
		)
		if err != nil {
			panic(err)
		}
		f.jwtSvc = svc
	}
	return f.jwtSvc
}

func (f *Factory) DeviceRepository() *auth.DeviceRepository {
	if f.deviceRepo == nil {
		f.deviceRepo = auth.NewDeviceRepository()
	}
	return f.deviceRepo
}

func (f *Factory) ClaimsProvider() auth.AppClaimsProvider {
	if f.claimsProvider == nil {
		f.claimsProvider = auth.NewRouterClaimsProvider(
			f.db, f.DeviceRepository(), f.cfg.AppClaimsURLs, f.cfg.InternalSecret,
		)
	}
	return f.claimsProvider
}

func (f *Factory) SessionService() *auth.SessionService {
	if f.sessionSvc == nil {
		f.sessionSvc = auth.NewSessionService(f.db, f.DeviceRepository(), f.JWTService(), f.ClaimsProvider(), f.log)
	}
	return f.sessionSvc
}

func (f *Factory) PasswordService() *auth.PasswordService {
	if f.passSvc == nil {
		f.passSvc = auth.NewPasswordService(f.db, f.DeviceRepository(), f.SessionService(), f.cryptoMgr, f.log)
	}
	return f.passSvc
}

func (f *Factory) AuthHandler() *auth.Handler {
	if f.authHdlr == nil {
		f.authHdlr = auth.NewHandler(f.PasswordService(), f.SessionService())
	}
	return f.authHdlr
}

func (f *Factory) AdminHandler() *platform.AdminHandler {
	if f.adminHdlr == nil {
		f.adminRepo = platform.NewAdminRepository(f.db, f.cryptoMgr)
		f.adminSvc = platform.NewAdminService(f.db, f.adminRepo, f.AuditService(), f.IdempotencyStore(), f.cryptoMgr, f.log)
		f.adminHdlr = platform.NewAdminHandler(f.adminSvc)
	}
	return f.adminHdlr
}

func (f *Factory) PlatformDeviceHandler() *platform.DeviceHandler {
	if f.platformDevHdlr == nil {
		f.platformDevHdlr = platform.NewDeviceHandler(f.db, f.SessionService(), f.AuditService())
	}
	return f.platformDevHdlr
}

func (f *Factory) IdentityHandler() *identity.Handler {
	if f.identityHdlr == nil {
		f.identitySvc = identity.NewService(f.db, f.cryptoMgr, f.AuditService(), f.log)
		f.identityHdlr = identity.NewHandler(f.identitySvc)
	}
	return f.identityHdlr
}

func (f *Factory) Router() chi.Router {
	f.routerOnce.Do(func() { f.router = buildRouter(f) })
	return f.router
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
func (f *Factory) AuditHandler() *audit.Handler {
	if f.auditHdlr == nil {
		f.auditHdlr = audit.NewHandler(f.AuditService())
	}
	return f.auditHdlr
}