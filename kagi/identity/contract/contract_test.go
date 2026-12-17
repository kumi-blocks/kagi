package contract_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/kumi-blocks/kagi/kagi/identity/contract"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func TestEventPayloadsMatchTheContract(t *testing.T) {
	at := time.Date(2026, 12, 16, 12, 0, 1, 0, time.FixedZone("BRT", -3*3600))
	revoked := toJSON(t, contract.ToAccessRevoked(domain.Revocation{TenantID: identitytest.TenantID, Subject: "u1", NotBefore: at}))
	want := `{"not_before":"2026-12-16T15:00:01Z","subject":"u1","tenant_id":"` + identitytest.TenantID.String() + `"}`
	if revoked != want {
		t.Fatalf("revoked = %s", revoked)
	}
	tenantWide := toJSON(t, contract.ToAccessRevoked(domain.Revocation{TenantID: identitytest.TenantID, NotBefore: at}))
	if want = `{"not_before":"2026-12-16T15:00:01Z","tenant_id":"` + identitytest.TenantID.String() + `"}`; tenantWide != want {
		t.Fatalf("tenant-wide = %s", tenantWide)
	}
	rotated := toJSON(t, contract.ToKeyRotated(domain.KeyRotation{TenantID: identitytest.PlatformID, KID: "v2", PreviousKID: "v1", ActivatesAt: at}))
	if want = `{"activates_at":"2026-12-16T15:00:01Z","kid":"v2","previous_kid":"v1","tenant_id":"` + identitytest.PlatformID.String() + `"}`; rotated != want {
		t.Fatalf("rotated = %s", rotated)
	}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
