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
	f := startForkWith(t, ctx, forkOptions{env: []string{"KAGI_DNS_SERVER=" + dnsServer.Addr, "KAGI_CONSOLE_JWKS_URI=" + bff.jwks}})
	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:tenants:write")
	tokenA, tenantA := startDomainAdmin(t, f)
	tokenB, _ := startDomainAdmin(t, f)

	var refused problemCode
	callAPI(t, f.api, tokenA, http.MethodPost, "/v1/identity-domains", `{"domain":"gmail.com"}`, http.StatusBadRequest, &refused)
	if refused.Code != string(domain.ErrDomainRefused.Code) {
		t.Fatalf("public domain = %+v", refused)
	}
	var claimA, claimB identityDomain
	callAPI(t, f.api, tokenA, http.MethodPost, "/v1/identity-domains", `{"domain":"Acme.test"}`, http.StatusCreated, &claimA)
	callAPI(t, f.api, tokenB, http.MethodPost, "/v1/identity-domains", `{"domain":"acme.test"}`, http.StatusCreated, &claimB)
	if claimA.Domain != "acme.test" || claimA.Status != "pending" || claimA.TXTName != "_kumi-challenge.acme.test" || claimA.TXTValue == claimB.TXTValue {
		t.Fatalf("claims = %+v / %+v", claimA, claimB)
	}

	var unverified problemCode
	callAPI(t, f.api, tokenA, http.MethodPost, "/v1/identity-domains/acme.test/verify", "", http.StatusConflict, &unverified)
	if unverified.Code != string(domain.ErrDomainUnverified.Code) {
		t.Fatalf("without the record = %+v", unverified)
	}
	dnsServer.SetTXT(claimA.TXTName, "v=spf1 -all", claimA.TXTValue, claimB.TXTValue)
	var verified identityDomain
	callAPI(t, f.api, tokenA, http.MethodPost, "/v1/identity-domains/acme.test/verify", "", http.StatusOK, &verified)
	if verified.Status != "verified" {
		t.Fatalf("verified = %+v", verified)
	}

	var taken problemCode
	callAPI(t, f.api, tokenB, http.MethodPost, "/v1/identity-domains/acme.test/verify", "", http.StatusConflict, &taken)
	if taken.Code != string(domain.ErrDomainTaken.Code) {
		t.Fatalf("second tenant = %+v", taken)
	}

	release := "/v1/tenants/" + tenantA.String() + "/identity-domains/acme.test/release"
	var app problemCode
	callAPI(t, f.api, platformToken, http.MethodPost, release, "", http.StatusForbidden, &app)
	if app.Code != string(errs.InsufficientScope.Code) {
		t.Fatalf("release by an app = %+v", app)
	}
	waitForLog(t, f, backfilledLine)
	operator := openKagiAPI(t, f, bff, signInWithTOTP(t, f, bff, bootstrapEmail, bootstrapPass))
	callKagiAs(t, f, operator, http.MethodPost, release, "", http.StatusNoContent, nil)
	checkAuditFactBy(t, f, tenantA, domain.ActionDomainReleased, readEventActor(t, f, operator.token), true)
	var listA struct {
		Data []identityDomain `json:"data"`
	}
	callAPI(t, f.api, tokenA, http.MethodGet, "/v1/identity-domains", "", http.StatusOK, &listA)
	if len(listA.Data) != 0 {
		t.Fatalf("tenant A after the release = %+v", listA)
	}
	callAPI(t, f.api, tokenB, http.MethodPost, "/v1/identity-domains/acme.test/verify", "", http.StatusOK, &verified)
	if verified.Status != "verified" {
		t.Fatalf("tenant B after the release = %+v", verified)
	}
}

func startDomainAdmin(t *testing.T, f startedFork) (string, ids.UUID) {
	t.Helper()
	tenant := ids.NewV7()
	provisionTenant(t, f, tenant)
	app := seedAdminApp(t, f, tenant)
	return issueToken(t, f.idp, app.ClientID, app.ClientSecret, "kagi:idps:read kagi:idps:write"), tenant
}
