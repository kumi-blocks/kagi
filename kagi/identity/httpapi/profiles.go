package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

const profileStepUp = "Asks a token with amr mfa from a person, when the tenant requires the second factor, as it changes the access of " +
	"every person who has the profile."

type tenantProfileBody struct {
	Name         string     `json:"name"`
	Kind         string     `json:"kind" enum:"system,custom" doc:"system profiles come from the catalog and are read-only"`
	Description  string     `json:"description"`
	Scopes       []string   `json:"scopes"`
	PlatformOnly bool       `json:"platform_only" doc:"Has a platform-only scope, so it exists only in the platform tenant"`
	UsersCount   int        `json:"users_count" doc:"How many people of the tenant have it"`
	Pending      bool       `json:"recompute_pending" doc:"The people who have it still get the scopes of before its last change; Kagi retries"`
	CreatedAt    *time.Time `json:"created_at,omitempty"`
	UpdatedAt    *time.Time `json:"updated_at,omitempty"`
}

type tenantProfileOutput struct {
	Body tenantProfileBody
}

type tenantProfileListOutput struct {
	Body struct {
		Data []tenantProfileBody `json:"data"`
	}
}

type profilePath struct {
	ProfileName string `path:"profile_name" pattern:"^[a-z][a-z0-9-]{1,62}$"`
}

type profileWriteBody struct {
	Description string   `json:"description,omitempty" maxLength:"200"`
	Scopes      []string `json:"scopes" minItems:"1" maxItems:"200" doc:"Scopes of the catalog; in a tenant whose contract Kagi knows, only of its products and of the extensions available to it"`
}

type createProfileInput struct {
	Body struct {
		Name        string   `json:"name" pattern:"^[a-z][a-z0-9-]{1,62}$" doc:"Not the name of a system profile"`
		Description string   `json:"description,omitempty" maxLength:"200"`
		Scopes      []string `json:"scopes" minItems:"1" maxItems:"200" doc:"Scopes of the catalog; in a tenant whose contract Kagi knows, only of its products and of the extensions available to it"`
	}
}

type replaceProfileInput struct {
	ProfileName string `path:"profile_name" pattern:"^[a-z][a-z0-9-]{1,62}$"`
	Body        profileWriteBody
}

// profileInUseProblem is the 409 of a profile people have, with how many.
type profileInUseProblem struct {
	errs.Problem
	UsersCount int `json:"users_count"`
}

func (p *profileInUseProblem) Error() string             { return string(p.Code) + ": " + p.Detail }
func (p *profileInUseProblem) GetStatus() int            { return p.Status }
func (p *profileInUseProblem) ContentType(string) string { return errs.ProblemContentType }

const profilePathPattern = "/v1/profiles/{profile_name}"

func (r registrar) registerProfiles() {
	register(r, operation{
		id: "listProfiles", method: http.MethodGet, path: "/v1/profiles", summary: "List the profiles the tenant can give",
		description: "The system profiles of the catalog, without the platform-only ones outside the platform tenant, then the tenant's own.",
		tag:         tagProfiles, scope: "kagi:profiles:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*tenantProfileListOutput, error) {
		view, platform, err := r.readProfiles(ctx)
		if err != nil {
			return nil, err
		}
		out := &tenantProfileListOutput{}
		out.Body.Data = []tenantProfileBody{}
		for _, p := range r.uc.Catalog.ListProfiles(platform) {
			out.Body.Data = append(out.Body.Data, toSystemProfile(p, view.UsersCount[p.Name]))
		}
		for _, p := range view.Custom {
			out.Body.Data = append(out.Body.Data, toTenantProfile(p, view.UsersCount[p.Name]))
		}
		return out, nil
	})
	register(r, operation{
		id: "getProfile", method: http.MethodGet, path: profilePathPattern, summary: "Get a profile", tag: tagProfiles,
		scope: "kagi:profiles:read", surface: surfaceQuery, errors: []errs.Definition{errs.NotFound},
	}, func(ctx context.Context, in *profilePath) (*tenantProfileOutput, error) {
		view, platform, err := r.readProfiles(ctx)
		if err != nil {
			return nil, err
		}
		if p, ok := r.uc.Catalog.FindProfile(in.ProfileName); ok && (platform || !p.PlatformOnly) {
			return &tenantProfileOutput{Body: toSystemProfile(p, view.UsersCount[p.Name])}, nil
		}
		for _, p := range view.Custom {
			if p.Name == in.ProfileName {
				return &tenantProfileOutput{Body: toTenantProfile(p, view.UsersCount[p.Name])}, nil
			}
		}
		return nil, errs.Newf(errs.NotFound, "profile %s not found", in.ProfileName)
	})
	r.registerProfileWrites()
}

func (r registrar) registerProfileWrites() {
	register(r, operation{
		id: "createProfile", method: http.MethodPost, path: "/v1/profiles", summary: "Create a profile of the tenant",
		description: "At most KAGI_MAX_PROFILES per tenant (50 by default). The caller holds every scope it gives. " + profileStepUp,
		tag:         tagProfiles, scope: "kagi:profiles:write", surface: surfaceWrite, status: http.StatusCreated,
		errors: []errs.Definition{
			errcodes.ScopeNotInCatalog, errcodes.ScopePlatformOnly, errcodes.ScopeCallerRefused, errcodes.ScopeNotHeld,
			errs.ModuleNotContracted, errs.QuotaExceeded, errs.Conflict,
		},
	}, func(ctx context.Context, in *createProfileInput) (*tenantProfileOutput, error) {
		p, err := r.uc.CreateProfile.Execute(ctx, command.ProfileInput{Actor: readActor(ctx), Name: in.Body.Name, Description: in.Body.Description, Scopes: in.Body.Scopes})
		if err != nil {
			return nil, err
		}
		return &tenantProfileOutput{Body: toTenantProfile(p, 0)}, nil
	})
	register(r, operation{
		id: "replaceProfile", method: http.MethodPut, path: profilePathPattern, summary: "Replace the description and scopes of a profile",
		description: "The people who have it get the new scopes at once; a scope taken away leaves their tokens within 5 minutes. " +
			"The caller holds every scope it adds. " + profileStepUp,
		tag: tagProfiles, scope: "kagi:profiles:write", surface: surfaceWrite,
		errors: []errs.Definition{
			errcodes.ScopeNotInCatalog, errcodes.ScopePlatformOnly, errcodes.ScopeCallerRefused, errcodes.ScopeNotHeld,
			errs.ModuleNotContracted, errs.NotFound, errs.Conflict,
		},
	}, func(ctx context.Context, in *replaceProfileInput) (*tenantProfileOutput, error) {
		p, err := r.uc.ReplaceProfile.Execute(ctx, command.ProfileInput{Actor: readActor(ctx), Name: in.ProfileName, Description: in.Body.Description, Scopes: in.Body.Scopes})
		if err != nil {
			return nil, err
		}
		view, _, err := r.readProfiles(ctx)
		if err != nil {
			return nil, err
		}
		return &tenantProfileOutput{Body: toTenantProfile(p, view.UsersCount[p.Name])}, nil
	})
	register(r, operation{
		id: "deleteProfile", method: http.MethodDelete, path: profilePathPattern, summary: "Delete a profile nobody has",
		description: "A profile people have answers 409 with users_count. " + profileStepUp,
		tag:         tagProfiles, scope: "kagi:profiles:write", surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errcodes.ProfileInUse, errs.NotFound, errs.Conflict},
	}, func(ctx context.Context, in *profilePath) (*noContent, error) {
		err := r.uc.DeleteProfile.Execute(ctx, command.DeleteProfileInput{Actor: readActor(ctx), Name: in.ProfileName})
		var inUse *domain.ProfileInUseError
		if errors.As(err, &inUse) {
			return nil, buildProfileInUseProblem(ctx, "/v1/profiles/"+in.ProfileName, inUse)
		}
		return nil, err
	})
	documentUsersCount(r.api.OpenAPI().Paths[profilePathPattern].Delete)
}

func (r registrar) readProfiles(ctx context.Context) (view query.ProfilesView, platform bool, err error) {
	tenant, err := tenancy.Require(ctx)
	if err != nil {
		return query.ProfilesView{}, false, err
	}
	view, err = r.uc.Queries.ListProfiles(ctx)
	return view, r.uc.IsPlatform(tenant.ID), err
}

func buildProfileInUseProblem(ctx context.Context, instance string, inUse *domain.ProfileInUseError) error {
	return &profileInUseProblem{Problem: errs.ToProblem(inUse, instance, readTraceID(ctx)), UsersCount: inUse.UsersCount}
}

func documentUsersCount(op *huma.Operation) {
	content := op.Responses[strconv.Itoa(http.StatusConflict)].Content[errs.ProblemContentType]
	content.Schema.AllOf = append(content.Schema.AllOf, &huma.Schema{Type: huma.TypeObject, Properties: map[string]*huma.Schema{
		"users_count": {Type: huma.TypeInteger, Format: "int64", Description: "How many people have the profile, with ProfileInUse"},
	}})
}

func toSystemProfile(p domain.Profile, users int) tenantProfileBody {
	return tenantProfileBody{
		Name: p.Name, Kind: string(domain.ProfileKindSystem), Description: p.Description, Scopes: orEmpty(p.Scopes),
		PlatformOnly: p.PlatformOnly, UsersCount: users,
	}
}

func toTenantProfile(p domain.TenantProfile, users int) tenantProfileBody {
	return tenantProfileBody{
		Name: p.Name, Kind: string(domain.ProfileKindCustom), Description: p.Description, Scopes: orEmpty(p.Scopes),
		UsersCount: users, Pending: p.RecomputePending, CreatedAt: readOptionalTime(p.CreatedAt), UpdatedAt: readOptionalTime(p.UpdatedAt),
	}
}

func readOptionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
