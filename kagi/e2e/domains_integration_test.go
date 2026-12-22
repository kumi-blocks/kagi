//go:build integration

package e2e

import (
	"context"
	"net/http"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/dns/dnstest"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

type identityDomain struct {
	Domain   string `json:"domain"`
	Status   string `json:"status"`
	TXTName  string `json:"txt_name"`
	TXTValue string `json:"txt_value"`
}

type problemCode struct {
	Code string `json:"code"`
}

// TestTenantsProveTheirEmailDomainsThroughDNS runs ADR 34 point 6 on the fork's binary, with KAGI_DNS_SERVER on a DNS
// server of the test: the TXT record verifies the claim, a public domain is refused, the second tenant to verify the
// domain gets domain_taken, a person of the platform releases it, an app does not, and the audit fact of the release is published in the tenant that lost the domain.
func TestTenantsProveTheirEmailDomainsThroughDNS(t *testing.T) {
	ctx := context.Background()
	dnsServer := dnstest.Start(t)
	bff := startConsoleBFF(t)
	f := startForkWith(t, ctx, forkOptions{env: append(resetEnv("env"), "KAGI_DNS_SERVER="+dnsServer.Addr, "KAGI_CONSOLE_JWKS_URI="+bff.jwks)})
	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:users:read")
	operator := enterOperator(t, f, bff)
	adminA, tenantA := startDomainAdmin(t, f, bff, operator, "admin.a@acme.test")
	adminB, _ := startDomainAdmin(t, f, bff, operator, "admin.b@acme.test")

	var refused problemCode
	callKagiAs(t, f, adminA, http.MethodPost, "/v1/identity-domains", `{"domain":"gmail.com"}`, http.StatusBadRequest, &refused)
	if refused.Code != string(domain.ErrDomainRefused.Code) {
		t.Fatalf("public domain = %+v", refused)
	}
	var claimA, claimB identityDomain
	callKagiAs(t, f, adminA, http.MethodPost, "/v1/identity-domains", `{"domain":"Acme.test"}`, http.StatusCreated, &claimA)
	callKagiAs(t, f, adminB, http.MethodPost, "/v1/identity-domains", `{"domain":"acme.test"}`, http.StatusCreated, &claimB)
	if claimA.Domain != "acme.test" || claimA.Status != "pending" || claimA.TXTName != "_kumi-challenge.acme.test" || claimA.TXTValue == claimB.TXTValue {
		t.Fatalf("claims = %+v / %+v", claimA, claimB)
	}

	var unverified problemCode
	callKagiAs(t, f, adminA, http.MethodPost, "/v1/identity-domains/acme.test/verify", "", http.StatusConflict, &unverified)
	if unverified.Code != string(domain.ErrDomainUnverified.Code) {
		t.Fatalf("without the record = %+v", unverified)
	}
	dnsServer.SetTXT(claimA.TXTName, "v=spf1 -all", claimA.TXTValue, claimB.TXTValue)
	var verified identityDomain
	callKagiAs(t, f, adminA, http.MethodPost, "/v1/identity-domains/acme.test/verify", "", http.StatusOK, &verified)
	if verified.Status != "verified" {
		t.Fatalf("verified = %+v", verified)
	}

	var taken problemCode
	callKagiAs(t, f, adminB, http.MethodPost, "/v1/identity-domains/acme.test/verify", "", http.StatusConflict, &taken)
	if taken.Code != string(domain.ErrDomainTaken.Code) {
		t.Fatalf("second tenant = %+v", taken)
	}

	release := "/v1/tenants/" + tenantA.String() + "/identity-domains/acme.test/release"
	var app problemCode
	callAPI(t, f.api, platformToken, http.MethodPost, release, "", http.StatusForbidden, &app)
	if app.Code != string(errs.InsufficientScope.Code) {
		t.Fatalf("release by an app = %+v", app)
	}
	callKagiAs(t, f, operator, http.MethodPost, release, "", http.StatusNoContent, nil)
	checkAuditFactBy(t, f, tenantA, domain.ActionDomainReleased, readPersonActor(t, f, operator), true)
	var listA struct {
		Data []identityDomain `json:"data"`
	}
	callKagiAs(t, f, adminA, http.MethodGet, "/v1/identity-domains", "", http.StatusOK, &listA)
	if len(listA.Data) != 0 {
		t.Fatalf("tenant A after the release = %+v", listA)
	}
	callKagiAs(t, f, adminB, http.MethodPost, "/v1/identity-domains/acme.test/verify", "", http.StatusOK, &verified)
	if verified.Status != "verified" {
		t.Fatalf("tenant B after the release = %+v", verified)
	}
}

func startDomainAdmin(t *testing.T, f startedFork, bff consoleBFF, operator personAPI, email string) (personAPI, ids.UUID) {
	t.Helper()
	tenant := ids.NewV7()
	provisionTenant(t, f, tenant)
	return inviteAdmin(t, f, bff, operator, tenant, email).personAPI, tenant
}
