package auth

import (
	"context"

	"github.com/google/uuid"
)

type ActorKind int

const (
	ActorKindUnknown ActorKind = iota
	ActorKindPlatformAdmin
	ActorKindCompanyUser
)

func (k ActorKind) String() string {
	switch k {
	case ActorKindPlatformAdmin:
		return "platform_admin"
	case ActorKindCompanyUser:
		return "company_user"
	default:
		return "unknown"
	}
}

const (
	RoleTypeRegular    = 1
	RoleTypeElevated   = 2
	RoleTypeSuperAdmin = 4
)

const (
	LocationScopeAll      = "all"
	LocationScopePrimary  = "primary"
	LocationScopeSelected = "selected"
)

type Actor struct {
	Kind              ActorKind
	AdminID           uuid.UUID
	CompanyID         int64
	CompanyUUID       uuid.UUID
	UserID            uuid.UUID
	RoleType          int
	RoleName          string
	Mask              Mask
	Username          string
	DeviceID          string
	JTI               string
	PrimaryLocationID int64
	LocationScope     string
}

func (a Actor) IsPlatformAdmin() bool     { return a.Kind == ActorKindPlatformAdmin }
func (a Actor) IsCompanyUser() bool       { return a.Kind == ActorKindCompanyUser }
func (a Actor) IsSuperAdmin() bool        { return a.RoleType == RoleTypeSuperAdmin }
func (a Actor) HasLocationScopeAll() bool { return a.LocationScope == LocationScopeAll }

type actorCtxKey struct{}

func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorCtxKey{}, a)
}

func FromContext(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorCtxKey{}).(Actor)
	return a, ok
}

func MustFromContext(ctx context.Context) Actor {
	a, ok := FromContext(ctx)
	if !ok {
		panic("auth: MustFromContext called without actor in context")
	}
	return a
}
