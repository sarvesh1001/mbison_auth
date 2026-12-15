
package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

// ============================================================
// Root config
// ============================================================

type Config struct {
	Env          string
	Port         int
	MetricsToken string

	DB         DBConfig
	JWT        JWTConfig
	Encryption EncryptionConfig

	InternalSecret string
	AppClaimsURLs  map[string]string

	Security    SecurityConfig
	RateLimiting RateLimitingConfig
}

// ============================================================
// Database configuration
// Compatible with mr-store-manager/internal/config
// ============================================================

type DBConfig struct {
	Host     string
	Port     int
	ReadHost string
	ReadPort int
	User     string
	Password string
	Name     string
	SSLMode  string

	MaxConns          int32
	MinConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
	ConnectTimeout    time.Duration
	StatementTimeout  time.Duration

	// Retains support for the existing DATABASE_URL.
	DSNValue string
}

func (d DBConfig) DSN() string {
	if d.DSNValue != "" {
		return d.DSNValue
	}

	return fmt.Sprintf(
		"postgres://%s:%s@%s:%d/%s?sslmode=%s",
		url.QueryEscape(d.User),
		url.QueryEscape(d.Password),
		d.Host,
		d.Port,
		d.Name,
		d.SSLMode,
	)
}

func (d DBConfig) ReadDSN() string {
	if d.ReadHost == "" {
		return d.DSN()
	}

	port := d.ReadPort
	if port <= 0 {
		port = d.Port
	}

	return fmt.Sprintf(
		"postgres://%s:%s@%s:%d/%s?sslmode=%s",
		url.QueryEscape(d.User),
		url.QueryEscape(d.Password),
		d.ReadHost,
		port,
		d.Name,
		d.SSLMode,
	)
}

func (d DBConfig) HasReadReplica() bool {
	return d.ReadHost != ""
}

// ============================================================
// JWT configuration
// ============================================================

type JWTConfig struct {
	Secret         string
	AccessTTL      time.Duration
	RefreshTTL     time.Duration
	DefaultIssuer  string
	StoreIssuer    string
	AllowedIssuers []string
}

// ============================================================
// Encryption configuration
// ============================================================

type EncryptionConfig struct {
	MasterKey string
	HMACKey   string
	KeyID     string
}

// ============================================================
// Security configuration
// ============================================================

type SecurityConfig struct {
	CORSOrigins []string
}

// ============================================================
// Rate limiting configuration
// ============================================================

type RateLimitingConfig struct {
	GlobalRPS           float64
	MPINVerifyPerMinute int
}

// ============================================================
// Environment loading
// ============================================================

func (c *Config) IsProduction() bool {
	return c.Env == "production"
}

func Load() (*Config, error) {
	_ = godotenv.Load()

	cfg := &Config{
		Env:           getEnv("APP_ENV", "development"),
		Port:          getEnvInt("PORT", 8081),
		MetricsToken:  os.Getenv("METRICS_TOKEN"),
		AppClaimsURLs: make(map[string]string),
	}

	// Database
	dbCfg, err := loadDBConfig()
	if err != nil {
		return nil, err
	}
	cfg.DB = dbCfg

	// JWT
	cfg.JWT.Secret = os.Getenv("JWT_SECRET")
	if cfg.JWT.Secret == "" {
		return nil, fmt.Errorf("JWT_SECRET is required")
	}

	cfg.JWT.AccessTTL = getEnvDuration(
		"JWT_ACCESS_TTL", 15*time.Minute,
	)
	cfg.JWT.RefreshTTL = getEnvDuration(
		"JWT_REFRESH_TTL", 168*time.Hour,
	)
	cfg.JWT.DefaultIssuer = getEnv(
		"JWT_DEFAULT_ISSUER", "mbison-auth",
	)
	cfg.JWT.StoreIssuer = getEnv(
		"JWT_STORE_ISSUER", "mr-store-api",
	)
	cfg.JWT.AllowedIssuers = splitCSV(
		getEnv(
			"JWT_ALLOWED_ISSUERS",
			"mr-store-api,mbison-auth",
		),
	)

	// Encryption
	cfg.Encryption.MasterKey = os.Getenv("ENCRYPTION_MASTER_KEY")
	cfg.Encryption.HMACKey = os.Getenv("ENCRYPTION_HMAC_KEY")
	cfg.Encryption.KeyID = os.Getenv("ENCRYPTION_KEY_ID")

	// Internal service authentication
	cfg.InternalSecret = os.Getenv("INTERNAL_AUTH_SECRET")

	if u := strings.TrimSpace(os.Getenv("HR_CLAIMS_URL")); u != "" {
		cfg.AppClaimsURLs["hr"] = u
	}

	if u := strings.TrimSpace(os.Getenv("INVOICE_CLAIMS_URL")); u != "" {
		cfg.AppClaimsURLs["invoice"] = u
	}

	// Security
	cfg.Security.CORSOrigins = splitCSV(
		os.Getenv("CORS_ORIGINS"),
	)

	// Rate limiting
	cfg.RateLimiting.GlobalRPS = 100
	cfg.RateLimiting.MPINVerifyPerMinute = getEnvInt(
		"AUTH_RATE_LIMIT_PER_MIN", 20,
	)

	return cfg, nil
}

// ============================================================
// Database loader
// ============================================================

func loadDBConfig() (DBConfig, error) {
	d := DBConfig{
		MaxConns:          int32(getEnvInt("DB_MAX_CONNS", 25)),
		MinConns:          int32(getEnvInt("DB_MIN_CONNS", 5)),
		MaxConnLifetime:   30 * time.Minute,
		MaxConnIdleTime:   getEnvDuration("DB_MAX_CONN_IDLE_TIME", 5*time.Minute),
		HealthCheckPeriod: getEnvDuration("DB_HEALTH_CHECK_PERIOD", 30*time.Second),
		ConnectTimeout:    getEnvDuration("DB_CONNECT_TIMEOUT", 5*time.Second),
		StatementTimeout:  getEnvDuration("DB_STATEMENT_TIMEOUT", 5*time.Second),
		SSLMode:           getEnv("DB_SSLMODE", "disable"),
		ReadHost:          getEnv("DB_READ_HOST", ""),
		ReadPort:          getEnvInt("DB_READ_PORT", 0),
	}

	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))

	if databaseURL != "" {
		u, err := url.Parse(databaseURL)
		if err != nil {
			return d, fmt.Errorf("invalid DATABASE_URL: %w", err)
		}

		if u.Scheme != "postgres" && u.Scheme != "postgresql" {
			return d, fmt.Errorf("DATABASE_URL must use postgres scheme")
		}

		d.Host = u.Hostname()
		d.Port = 5432

		if u.Port() != "" {
			p, err := strconv.Atoi(u.Port())
			if err != nil {
				return d, fmt.Errorf("invalid database port: %w", err)
			}
			d.Port = p
		}

		if u.User != nil {
			d.User = u.User.Username()
			d.Password, _ = u.User.Password()
		}

		d.Name = strings.TrimPrefix(u.Path, "/")

		if ssl := u.Query().Get("sslmode"); ssl != "" {
			d.SSLMode = ssl
		}

		d.DSNValue = databaseURL

	} else {
		d.Host = getEnv("DB_HOST", "localhost")
		d.Port = getEnvInt("DB_PORT", 6432)
		d.User = os.Getenv("DB_USER")
		d.Password = os.Getenv("DB_PASSWORD")
		d.Name = os.Getenv("DB_NAME")

		if d.User == "" || d.Name == "" {
			return d, fmt.Errorf(
				"DATABASE_URL or DB_USER and DB_NAME are required",
			)
		}
	}

	if d.Host == "" || d.Name == "" {
		return d, fmt.Errorf("invalid database configuration")
	}

	if d.Port <= 0 || d.Port > 65535 {
		return d, fmt.Errorf("DB_PORT out of range: %d", d.Port)
	}

	if d.MaxConns <= 0 {
		return d, fmt.Errorf("DB_MAX_CONNS must be greater than zero")
	}

	if d.MinConns < 0 || d.MinConns > d.MaxConns {
		return d, fmt.Errorf("DB_MIN_CONNS must be between zero and DB_MAX_CONNS")
	}

	if d.ReadPort < 0 || d.ReadPort > 65535 {
		return d, fmt.Errorf("DB_READ_PORT out of range: %d", d.ReadPort)
	}

	return d, nil
}

// ============================================================
// Environment helpers
// ============================================================

func getEnv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func getEnvInt(k string, def int) int {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func getEnvDuration(k string, def time.Duration) time.Duration {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}

	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))

	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}

	return out
}
