package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	SessionTypePlatformAdmin = "platform_admin"
	SessionTypeCompanyUser   = "company_user"

	AppStore   = "store"
	AppHR      = "hr"
	AppInvoice = "invoice"
)

func NormalizeAppCode(app string) string {
	switch app {
	case "", AppStore:
		return AppStore
	case AppHR, AppInvoice:
		return app
	default:
		return ""
	}
}

type Claims struct {
	AppCode           string `json:"app,omitempty"`
	SessionType       string `json:"session_type"`
	ActorID           string `json:"actor_id"`
	Username          string `json:"username"`
	RoleName          string `json:"role_name"`
	RoleType          int    `json:"role_type,omitempty"`
	CompanyID         int64  `json:"company_id,omitempty"`
	CompanyUUID       string `json:"company_uuid,omitempty"`
	DeviceID          string `json:"device_id"`
	Mask              uint64 `json:"mask"`
	PrimaryLocationID int64  `json:"primary_location_id,omitempty"`
	LocationScope     string `json:"location_scope,omitempty"`
	IsCompanyOwner    bool   `json:"is_company_owner,omitempty"`
	jwt.RegisteredClaims
}

type CreateAccessTokenInput struct {
	AppCode           string // "store" | "hr" | "invoice" (empty for platform_admin)
	SessionType       string
	ActorID           uuid.UUID
	Username          string
	RoleName          string
	RoleType          int
	CompanyID         int64
	CompanyUUID       uuid.UUID
	DeviceID          string
	Mask              Mask
	PrimaryLocationID int64
	LocationScope     string
	IsCompanyOwner    bool
}

type JWTService struct {
	secret         []byte
	accessTTL      time.Duration
	refreshTTL     time.Duration
	defaultIssuer  string
	storeIssuer    string
	allowedIssuers map[string]bool
}

func NewJWTService(
	secret string,
	accessTTL, refreshTTL time.Duration,
	defaultIssuer, storeIssuer string,
	allowedIssuers []string,
) (*JWTService, error) {
	if secret == "" {
		return nil, errors.New("auth: JWT secret is required")
	}
	if accessTTL <= 0 {
		accessTTL = 15 * time.Minute
	}
	if refreshTTL <= 0 {
		refreshTTL = 168 * time.Hour
	}
	if defaultIssuer == "" {
		defaultIssuer = "mbison-auth"
	}
	if storeIssuer == "" {
		storeIssuer = "mr-store-api"
	}
	allowed := map[string]bool{
		defaultIssuer: true,
		storeIssuer:   true,
	}
	for _, iss := range allowedIssuers {
		if iss != "" {
			allowed[iss] = true
		}
	}
	return &JWTService{
		secret:         []byte(secret),
		accessTTL:      accessTTL,
		refreshTTL:     refreshTTL,
		defaultIssuer:  defaultIssuer,
		storeIssuer:    storeIssuer,
		allowedIssuers: allowed,
	}, nil
}

func (s *JWTService) AccessTTL() time.Duration  { return s.accessTTL }
func (s *JWTService) RefreshTTL() time.Duration { return s.refreshTTL }

func (s *JWTService) issuerForApp(appCode string) string {
	// Keeps existing mbison-auth backend working with ZERO file edits at midnight!
	if appCode == AppStore {
		return s.storeIssuer
	}
	return s.defaultIssuer
}

func (s *JWTService) CreateAccessToken(in CreateAccessTokenInput) (tokenStr string, jti uuid.UUID, expiresAt time.Time, err error) {
	if in.ActorID == uuid.Nil {
		return "", uuid.Nil, time.Time{}, errors.New("auth: actor_id is required")
	}
	if in.DeviceID == "" {
		return "", uuid.Nil, time.Time{}, errors.New("auth: device_id is required")
	}

	var aud jwt.ClaimStrings
	issuer := s.defaultIssuer

	switch in.SessionType {
	case SessionTypePlatformAdmin:
		aud = jwt.ClaimStrings{"platform"}
	case SessionTypeCompanyUser:
		if in.CompanyID <= 0 || in.CompanyUUID == uuid.Nil {
			return "", uuid.Nil, time.Time{}, errors.New("auth: company_id and company_uuid are required")
		}
		app := NormalizeAppCode(in.AppCode)
		if app == "" {
			return "", uuid.Nil, time.Time{}, fmt.Errorf("auth: invalid app_code %q", in.AppCode)
		}
		in.AppCode = app
		issuer = s.issuerForApp(app)
		aud = jwt.ClaimStrings{app}
	default:
		return "", uuid.Nil, time.Time{}, fmt.Errorf("auth: invalid session_type %q", in.SessionType)
	}

	now := time.Now().UTC()
	expiresAt = now.Add(s.accessTTL)
	jti = uuid.New()

	var companyUUIDStr string
	if in.CompanyUUID != uuid.Nil {
		companyUUIDStr = in.CompanyUUID.String()
	}

	claims := Claims{
		AppCode:           in.AppCode,
		SessionType:       in.SessionType,
		ActorID:           in.ActorID.String(),
		Username:          in.Username,
		RoleName:          in.RoleName,
		RoleType:          in.RoleType,
		CompanyID:         in.CompanyID,
		CompanyUUID:       companyUUIDStr,
		DeviceID:          in.DeviceID,
		Mask:              uint64(in.Mask),
		PrimaryLocationID: in.PrimaryLocationID,
		LocationScope:     in.LocationScope,
		IsCompanyOwner:    in.IsCompanyOwner,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti.String(),
			Issuer:    issuer,
			Subject:   in.ActorID.String(),
			Audience:  aud,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(s.secret)
	if err != nil {
		return "", uuid.Nil, time.Time{}, fmt.Errorf("auth: sign access token: %w", err)
	}
	return signed, jti, expiresAt, nil
}

func (s *JWTService) ValidateAccessToken(tokenStr string) (*Claims, error) {
	if tokenStr == "" {
		return nil, ErrUnauthenticated
	}

	tok, err := jwt.ParseWithClaims(
		tokenStr,
		&Claims{},
		func(t *jwt.Token) (any, error) { return s.secret, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !tok.Valid {
		return nil, ErrUnauthenticated
	}

	claims, ok := tok.Claims.(*Claims)
	if !ok || !s.allowedIssuers[claims.Issuer] {
		return nil, ErrUnauthenticated
	}
	if _, err := uuid.Parse(claims.ID); err != nil {
		return nil, ErrUnauthenticated
	}
	if _, err := uuid.Parse(claims.ActorID); err != nil {
		return nil, ErrUnauthenticated
	}
	if claims.DeviceID == "" {
		return nil, ErrUnauthenticated
	}

	switch claims.SessionType {
	case SessionTypePlatformAdmin:
	case SessionTypeCompanyUser:
		if claims.CompanyID <= 0 {
			return nil, ErrUnauthenticated
		}
		if _, err := uuid.Parse(claims.CompanyUUID); err != nil {
			return nil, ErrUnauthenticated
		}
		if claims.AppCode == "" {
			claims.AppCode = AppStore // legacy Store JWTs without app field
		}
	default:
		return nil, ErrUnauthenticated
	}
	return claims, nil
}

func ClaimsToActor(c *Claims) (Actor, error) {
	if c == nil {
		return Actor{}, ErrUnauthenticated
	}
	actorID, err := uuid.Parse(c.ActorID)
	if err != nil {
		return Actor{}, ErrUnauthenticated
	}

	a := Actor{
		RoleType:          c.RoleType,
		RoleName:          c.RoleName,
		Mask:              Mask(c.Mask),
		Username:          c.Username,
		DeviceID:          c.DeviceID,
		JTI:               c.ID,
		PrimaryLocationID: c.PrimaryLocationID,
		LocationScope:     c.LocationScope,
	}

	switch c.SessionType {
	case SessionTypePlatformAdmin:
		a.Kind = ActorKindPlatformAdmin
		a.AdminID = actorID
	case SessionTypeCompanyUser:
		cu, err := uuid.Parse(c.CompanyUUID)
		if err != nil {
			return Actor{}, ErrUnauthenticated
		}
		a.Kind = ActorKindCompanyUser
		a.UserID = actorID
		a.CompanyID = c.CompanyID
		a.CompanyUUID = cu
	default:
		return Actor{}, ErrUnauthenticated
	}
	return a, nil
}

func GenerateRefreshToken() (rawToken, tokenHash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("auth: generate refresh token: %w", err)
	}
	rawToken = hex.EncodeToString(b)
	tokenHash = HashRefreshToken(rawToken)
	return rawToken, tokenHash, nil
}

func HashRefreshToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

const selectionTokenPurpose = "company_selection"

type SelectionClaims struct {
	Purpose    string `json:"purpose"`
	AppCode    string `json:"app"`
	UserID     string `json:"user_id"`
	DeviceID   string `json:"device_id"`
	Platform   string `json:"platform"`
	DeviceName string `json:"device_name,omitempty"`
	AppVersion string `json:"app_version,omitempty"`
	OSVersion  string `json:"os_version,omitempty"`
	jwt.RegisteredClaims
}

func (s *JWTService) CreateSelectionToken(userID uuid.UUID, appCode string, dev DeviceInfo) (string, error) {
	now := time.Now().UTC()
	app := NormalizeAppCode(appCode)
	if app == "" {
		app = AppStore
	}
	claims := SelectionClaims{
		Purpose:    selectionTokenPurpose,
		AppCode:    app,
		UserID:     userID.String(),
		DeviceID:   dev.DeviceID,
		Platform:   dev.Platform,
		DeviceName: dev.DeviceName,
		AppVersion: dev.AppVersion,
		OSVersion:  dev.OSVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			Issuer:    s.defaultIssuer,
			Subject:   userID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return tok.SignedString(s.secret)
}

func (s *JWTService) ValidateSelectionToken(tokenStr string) (*SelectionClaims, error) {
	if tokenStr == "" {
		return nil, ErrUnauthenticated
	}
	tok, err := jwt.ParseWithClaims(
		tokenStr,
		&SelectionClaims{},
		func(t *jwt.Token) (any, error) { return s.secret, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !tok.Valid {
		return nil, ErrUnauthenticated
	}
	claims, ok := tok.Claims.(*SelectionClaims)
	if !ok || claims.Purpose != selectionTokenPurpose || !s.allowedIssuers[claims.Issuer] {
		return nil, ErrUnauthenticated
	}
	if _, err := uuid.Parse(claims.UserID); err != nil || claims.DeviceID == "" {
		return nil, ErrUnauthenticated
	}
	if claims.AppCode == "" {
		claims.AppCode = AppStore
	}
	return claims, nil
}