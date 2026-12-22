package httpapi

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
	"github.com/kumi-blocks/kagi/kagi/identity/query"
)

const (
	onboardingScope       = "kagi:tenants:onboard"
	onboardingPeoplePath  = "/v1/tenants/{tenant_id}/onboarding/people"
	onboardingEnd         = "It works only until a person enters the tenant, by password or by SSO: after that the answer is KAGI-0047, whatever becomes of that person. "
	onboardingDescription = "Platform tenant only, with a token that proves MFA (amr mfa); the audit goes to the platform " +
		"tenant and to the customer tenant."
)

type onboardingPersonPath struct {
	TenantID string `path:"tenant_id" format:"uuid" doc:"Customer tenant"`
	UserID   string `path:"user_id" format:"uuid" doc:"User id of the onboarded person"`
}

type listOnboardingsInput struct {
	TenantID string `path:"tenant_id" format:"uuid" doc:"Customer tenant"`
	Limit    string `query:"limit" doc:"Page size, 1 to 200"`
	Cursor   string `query:"cursor" doc:"next_cursor of the previous page"`
}

type createOnboardingPersonInput struct {
	TenantID string `path:"tenant_id" format:"uuid" doc:"Customer tenant"`
	Body     struct {
		Username    string `json:"username" pattern:"^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,99}$"`
		DisplayName string `json:"display_name,omitempty" maxLength:"100"`
		Email       string `json:"email" format:"email" maxLength:"100" doc:"Required and unique among the people of every tenant: the console signs in by it"`
		Profile     string `json:"profile" enum:"tenant-admin,auditor"`
	}
}

type onboardingBody struct {
	UserID            string     `json:"user_id" format:"uuid"`
	Username          string     `json:"username"`
	DisplayName       string     `json:"display_name,omitempty" doc:"Left out once activated"`
	Email             string     `json:"email,omitempty" doc:"Left out once activated"`
	Profile           string     `json:"profile,omitempty" enum:"tenant-admin,auditor" doc:"Left out once activated"`
	Status            string     `json:"status" enum:"pending,expired,activated,cancelled" doc:"Reissue and cancel only while pending or expired, and until a person enters the tenant"`
	IssuedBy          string     `json:"issued_by" doc:"Subject of the operator who issued the current temporary password"`
	IssuedAt          time.Time  `json:"issued_at"`
	ExpiresAt         time.Time  `json:"expires_at" doc:"When the current temporary password stops signing in"`
	ActivatedAt       *time.Time `json:"activated_at,omitempty" doc:"When the person changed the temporary password at the first sign-in or, without that, first entered by SSO"`
	CancelledAt       *time.Time `json:"cancelled_at,omitempty"`
	TemporaryPassword string     `json:"temporary_password,omitempty" doc:"Only in the answer of the create and of the reissue, once; the first sign-in must change it"`
}

type onboardingOutput struct {
	Body onboardingBody
}

type onboardingWithPasswordOutput struct {
	CacheControl string `header:"Cache-Control"`
	Body         onboardingBody
}

type onboardingListOutput struct {
	Body struct {
		Data []onboardingBody `json:"data"`
		Page page.Info        `json:"page"`
	}
}

func (r registrar) registerOnboarding() {
	register(r, operation{
		id: "createOnboardingPerson", method: http.MethodPost, path: onboardingPeoplePath, summary: "Onboard a person into a customer tenant",
		description: "Creates a tenant-admin or an auditor of the customer tenant with a temporary password, answered only once. " + onboardingEnd + onboardingDescription,
		tag:         tagTenants, scope: onboardingScope, surface: surfaceWrite, status: http.StatusCreated,
		errors: []errs.Definition{errcodes.MFARequired, errcodes.PasswordPolicyViolation, errcodes.EmailUnavailable, errcodes.TenantEntered, errs.Conflict, errs.NotFound},
	}, func(ctx context.Context, in *createOnboardingPersonInput) (*onboardingWithPasswordOutput, error) {
		b := in.Body
		onboarding, err := r.uc.CreateOnboardingPerson.Execute(ctx, command.CreateOnboardingPersonInput{
			Actor: readActor(ctx), TenantID: parseID(in.TenantID), Username: b.Username, DisplayName: b.DisplayName, Email: b.Email, Profile: b.Profile,
		})
		if err != nil {
			return nil, err
		}
		return toOnboardingWithPassword(onboarding), nil
	})
	register(r, operation{
		id: "listOnboardings", method: http.MethodGet, path: onboardingPeoplePath, summary: "List the people the platform onboarded into a customer tenant",
		description: "Only the people the platform onboarded, newest first; the rest of the tenant's people are the customer's. " + onboardingDescription,
		tag:         tagTenants, scope: onboardingScope, surface: surfaceQuery,
		errors: []errs.Definition{errcodes.MFARequired, errs.NotFound, errs.InvalidCursor},
	}, func(ctx context.Context, in *listOnboardingsInput) (*onboardingListOutput, error) {
		req, err := pageInput{Limit: in.Limit, Cursor: in.Cursor}.toRequest()
		if err != nil {
			return nil, err
		}
		result, err := r.uc.Onboardings.ListOnboardings(ctx, query.ListOnboardingsInput{Actor: readActor(ctx), TenantID: parseID(in.TenantID), Page: req})
		if err != nil {
			return nil, err
		}
		out := &onboardingListOutput{}
		out.Body.Data, out.Body.Page = mapList(result.Items, toOnboarding), result.Info()
		return out, nil
	})
	register(r, operation{
		id: "reissueTemporaryPassword", method: http.MethodPost, path: onboardingPeoplePath + "/{user_id}/reissue",
		summary:     "Issue a new temporary password to an onboarded person",
		description: "Only before the person's first sign-in; the previous temporary password stops signing in. " + onboardingEnd + onboardingDescription,
		tag:         tagTenants, scope: onboardingScope, surface: surfaceWrite,
		errors: []errs.Definition{errcodes.MFARequired, errcodes.OnboardingClosed, errcodes.TenantEntered, errcodes.PasswordPolicyViolation, errs.NotFound},
	}, func(ctx context.Context, in *onboardingPersonPath) (*onboardingWithPasswordOutput, error) {
		onboarding, err := r.uc.ReissueTemporaryPassword.Execute(ctx, command.OnboardingActionInput{
			Actor: readActor(ctx), TenantID: parseID(in.TenantID), UserID: parseID(in.UserID),
		})
		if err != nil {
			return nil, err
		}
		return toOnboardingWithPassword(onboarding), nil
	})
	register(r, operation{
		id: "cancelOnboarding", method: http.MethodPost, path: onboardingPeoplePath + "/{user_id}/cancel",
		summary:     "Cancel the onboarding of a person",
		description: "Only before the person's first sign-in: disables the person and revokes its tokens. " + onboardingEnd + onboardingDescription,
		tag:         tagTenants, scope: onboardingScope, surface: surfaceWrite,
		errors: []errs.Definition{errcodes.MFARequired, errcodes.OnboardingClosed, errcodes.TenantEntered, errs.NotFound},
	}, func(ctx context.Context, in *onboardingPersonPath) (*onboardingOutput, error) {
		onboarding, err := r.uc.CancelOnboarding.Execute(ctx, command.OnboardingActionInput{
			Actor: readActor(ctx), TenantID: parseID(in.TenantID), UserID: parseID(in.UserID),
		})
		if err != nil {
			return nil, err
		}
		return &onboardingOutput{Body: toOnboarding(onboarding)}, nil
	})
}

func toOnboarding(o domain.Onboarding) onboardingBody {
	c, u := o.Credential, o.User
	body := onboardingBody{
		UserID: c.UserID.String(), Username: u.Username, Status: string(o.Status), IssuedBy: c.IssuedBySubject,
		IssuedAt: toTimestamp(c.IssuedAt), ExpiresAt: toTimestamp(c.ExpiresAt), CancelledAt: toOptionalTimestamp(c.CancelledAt),
	}
	if o.Status == domain.OnboardingActivated {
		body.ActivatedAt = toOptionalTimestamp(&u.ActivatedAt)
		return body
	}
	body.DisplayName, body.Email = u.DisplayName, u.Email
	if i := slices.IndexFunc(u.Profiles, domain.IsOnboardingProfile); i >= 0 {
		body.Profile = u.Profiles[i]
	}
	return body
}

func toOnboardingWithPassword(o domain.Onboarding) *onboardingWithPasswordOutput {
	out := &onboardingWithPasswordOutput{CacheControl: cacheNoStore, Body: toOnboarding(o)}
	out.Body.TemporaryPassword = o.User.Password
	return out
}

func toOptionalTimestamp(t *time.Time) *time.Time {
	if t == nil || t.IsZero() {
		return nil
	}
	v := toTimestamp(*t)
	return &v
}
