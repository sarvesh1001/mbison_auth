package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
)

// AppClaimsRequest is sent by mbison-auth to a product microservice (e.g. mbison-hr-api)
// to fetch that user's app-specific role, bitmask, and location scope.
type AppClaimsRequest struct {
	AppCode        string    `json:"app_code"`
	CompanyID      int64     `json:"company_id"`
	CompanyUUID    uuid.UUID `json:"company_uuid"`
	UserID         uuid.UUID `json:"user_id"`
	Username       string    `json:"username"`
	IsCompanyOwner bool      `json:"is_company_owner"`
}

// AppClaimsResponse is returned by the product microservice.
type AppClaimsResponse struct {
	Allowed           bool     `json:"allowed"`
	DenyCode          string   `json:"deny_code,omitempty"`
	DenyMessage       string   `json:"deny_message,omitempty"`
	RoleName          string   `json:"role_name"`
	RoleType          int      `json:"role_type"`
	Mask              uint64   `json:"mask"`
	PrimaryLocationID int64    `json:"primary_location_id"`
	LocationScope     string   `json:"location_scope"`
	Permissions       []string `json:"permissions,omitempty"`
}

type AppClaimsProvider interface {
	ResolveClaims(ctx context.Context, appCode string, membership *CompanyMembership) (*AppClaimsResponse, error)
}

// RouterClaimsProvider routes "store" to existing Store tables (zero Store changes!)
// and routes "hr" / "invoice" to their respective microservice HTTP hooks.
type RouterClaimsProvider struct {
	db             *db.Client
	deviceRepo     *DeviceRepository
	appURLs        map[string]string
	internalSecret string
	httpClient     *http.Client
}

func NewRouterClaimsProvider(
	dbClient *db.Client,
	deviceRepo *DeviceRepository,
	appURLs map[string]string,
	internalSecret string,
) *RouterClaimsProvider {
	return &RouterClaimsProvider{
		db:             dbClient,
		deviceRepo:     deviceRepo,
		appURLs:        appURLs,
		internalSecret: internalSecret,
		httpClient:     &http.Client{Timeout: 3 * time.Second},
	}
}

func (p *RouterClaimsProvider) ResolveClaims(
	ctx context.Context,
	appCode string,
	m *CompanyMembership,
) (*AppClaimsResponse, error) {
	if appCode == AppStore || appCode == "" {
		// Legacy/Current Store path: preserves 100% of existing Store permissions & location scope
		storeM, err := p.deviceRepo.LoadCompanyMembershipByID(ctx, p.db.DBTX(), m.UserID, m.CompanyID)
		if err != nil {
			return nil, err
		}
		if err := checkCompanyAllowLogin(storeM); err != nil {
			return nil, err
		}
		return &AppClaimsResponse{
			Allowed:           true,
			RoleName:          storeM.RoleName,
			RoleType:          RoleTypeRegular,
			Mask:              uint64(storeM.Mask),
			PrimaryLocationID: storeM.PrimaryLocationID,
			LocationScope:     storeM.LocationScope,
			Permissions:       NamesFromMask(storeM.Mask),
		}, nil
	}

	// Global company check for non-store apps (only block if company itself is suspended/closed)
	if m.CompanyStatus == "suspended" {
		return nil, ErrCompanySuspended
	}
	if m.CompanyStatus == "closed" {
		return nil, ErrCompanyClosed
	}

	hookURL, ok := p.appURLs[appCode]
	if !ok || hookURL == "" {
		return nil, apperr.Forbidden("APP_NOT_ENABLED", fmt.Sprintf("%s module is not configured", appCode))
	}

	payload, err := json.Marshal(AppClaimsRequest{
		AppCode:        appCode,
		CompanyID:      m.CompanyID,
		CompanyUUID:    m.CompanyUUID,
		UserID:         m.UserID,
		Username:       m.Username,
		IsCompanyOwner: m.IsOwner,
	})
	if err != nil {
		return nil, apperr.Internal(err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hookURL, bytes.NewReader(payload))
	if err != nil {
		return nil, apperr.Internal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if p.internalSecret != "" {
		req.Header.Set("X-Internal-Secret", p.internalSecret)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, apperr.Internal(fmt.Errorf("resolve %s claims: %w", appCode, err))
	}
	defer resp.Body.Close()

	var out AppClaimsResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, apperr.Internal(fmt.Errorf("decode %s claims: %w", appCode, err))
	}

	if resp.StatusCode >= 400 || !out.Allowed {
		code := out.DenyCode
		if code == "" {
			code = "APP_ACCESS_DENIED"
		}
		msg := out.DenyMessage
		if msg == "" {
			msg = fmt.Sprintf("you do not have access to %s", appCode)
		}
		return nil, apperr.Forbidden(code, msg)
	}

	return &out, nil
}