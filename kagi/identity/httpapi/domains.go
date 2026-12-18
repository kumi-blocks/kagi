package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/errcodes"
)

const domainStepUp = "Asks a token with amr mfa from a person, when the tenant requires the second factor."

type domainPath struct {
	Domain string `path:"domain" minLength:"1" maxLength:"253" doc:"The domain, as example.com"`
}

type claimDomainInput struct {
	Body struct {
		Domain string `json:"domain" minLength:"1" maxLength:"253" doc:"An email domain of the tenant, as example.com; an international one is kept in punycode"`
	}
}

type releaseDomainInput struct {
	TenantID string `path:"tenant_id" format:"uuid" doc:"Tenant that loses the domain"`
	Domain   string `path:"domain" minLength:"1" maxLength:"253"`
}

type domainBody struct {
	Domain        string     `json:"domain" doc:"Lower case, in punycode"`
	Status        string     `json:"status" enum:"pending,verified,lost" doc:"lost: the daily check failed three times in a row; verify again once the TXT record is back"`
	TXTName       string     `json:"txt_name" doc:"The DNS name of the TXT record that proves the domain"`
	TXTValue      string     `json:"txt_value" doc:"The text of the TXT record"`
	VerifiedAt    *time.Time `json:"verified_at,omitempty"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

type domainOutput struct {
	Body domainBody
}

type domainListOutput struct {
	Body struct {
		Data []domainBody `json:"data"`
	}
}

func (r registrar) registerIdentityDomains() {
	register(r, operation{
		id: "listIdentityDomains", method: http.MethodGet, path: "/v1/identity-domains", summary: "List the email domains of the tenant",
		description: "Each with the TXT record that proves it.",
		tag:         tagProviders, scope: "kagi:idps:read", surface: surfaceQuery,
	}, func(ctx context.Context, _ *struct{}) (*domainListOutput, error) {
		domains, err := r.uc.Domains.ListIdentityDomains(ctx)
		if err != nil {
			return nil, err
		}
		out := &domainListOutput{}
		out.Body.Data = mapList(domains, toDomain)
		return out, nil
	})
	register(r, operation{
		id: "claimIdentityDomain", method: http.MethodPost, path: "/v1/identity-domains", summary: "Claim an email domain",
		description: "The domain is pending until POST /v1/identity-domains/{domain}/verify finds its TXT record. Only the exact " +
			"domain: each subdomain is claimed apart. Public email domains and public suffixes are refused (KAGI-0041). " + domainStepUp,
		tag: tagProviders, scope: "kagi:idps:write", surface: surfaceWrite, status: http.StatusCreated,
		errors: []errs.Definition{errcodes.DomainRefused, errcodes.MFARequired, errs.Conflict},
	}, func(ctx context.Context, in *claimDomainInput) (*domainOutput, error) {
		claimed, err := r.uc.ClaimIdentityDomain.Execute(ctx, command.IdentityDomainInput{Actor: readActor(ctx), Domain: in.Body.Domain})
		if err != nil {
			return nil, err
		}
		return &domainOutput{Body: toDomain(claimed)}, nil
	})
	register(r, operation{
		id: "verifyIdentityDomain", method: http.MethodPost, path: "/v1/identity-domains/{domain}/verify", summary: "Verify an email domain",
		description: "Kagi reads the TXT record now. A record without the claim's value answers KAGI-0042; a domain another tenant " +
			"verified first answers KAGI-0040. " + domainStepUp,
		tag: tagProviders, scope: "kagi:idps:write", surface: surfaceWrite,
		errors: []errs.Definition{errcodes.DomainUnverified, errcodes.DomainTaken, errcodes.MFARequired, errs.NotFound},
	}, func(ctx context.Context, in *domainPath) (*domainOutput, error) {
		verified, err := r.uc.VerifyIdentityDomain.Execute(ctx, command.IdentityDomainInput{Actor: readActor(ctx), Domain: in.Domain})
		if err != nil {
			return nil, err
		}
		return &domainOutput{Body: toDomain(verified)}, nil
	})
	register(r, operation{
		id: "deleteIdentityDomain", method: http.MethodDelete, path: "/v1/identity-domains/{domain}", summary: "Remove an email domain",
		description: "A verified domain is free for another tenant to verify. " + domainStepUp,
		tag:         tagProviders, scope: "kagi:idps:write", surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errcodes.MFARequired, errs.NotFound},
	}, func(ctx context.Context, in *domainPath) (*noContent, error) {
		return nil, r.uc.DeleteIdentityDomain.Execute(ctx, command.IdentityDomainInput{Actor: readActor(ctx), Domain: in.Domain})
	})
	register(r, operation{
		id: "releaseTenantDomain", method: http.MethodPost, path: "/v1/tenants/{tenant_id}/identity-domains/{domain}/release",
		summary: "Release the email domain of a tenant",
		description: "Platform tenant only, for a dispute the support settles: the tenant loses its claim, and both audit logs record it. " +
			domainStepUp,
		tag: tagTenants, scope: "kagi:tenants:write", surface: surfaceWrite, status: http.StatusNoContent,
		errors: []errs.Definition{errcodes.MFARequired, errs.NotFound},
	}, func(ctx context.Context, in *releaseDomainInput) (*noContent, error) {
		return nil, r.uc.ReleaseTenantDomain.Execute(ctx, command.ReleaseTenantDomainInput{
			Actor: readActor(ctx), TenantID: parseID(in.TenantID), Domain: in.Domain,
		})
	})
}

func toDomain(d domain.TenantDomain) domainBody {
	body := domainBody{
		Domain: d.Domain, Status: string(d.Status), TXTName: d.ChallengeName(), TXTValue: d.ChallengeValue(), CreatedAt: toTimestamp(d.CreatedAt),
	}
	if d.VerifiedAt != nil {
		at := toTimestamp(*d.VerifiedAt)
		body.VerifiedAt = &at
	}
	if d.LastCheckedAt != nil {
		at := toTimestamp(*d.LastCheckedAt)
		body.LastCheckedAt = &at
	}
	return body
}
