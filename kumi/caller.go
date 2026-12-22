package kumi

import (
	"errors"
	"fmt"
	"sync"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
)

// CallerClaim is the kind of caller a token was issued to: person, operator, app or service:<name> (ADR 42)
const CallerClaim = auth.CallerClaim

var (
	platformMutex  sync.RWMutex
	platformTenant string
)

// UsePlatformTenant sets the tenant that operates the installation; Kagi passes TENANCY_TENANT_ID
func UsePlatformTenant(tenantID string) {
	platformMutex.Lock()
	defer platformMutex.Unlock()
	platformTenant = tenantID
}

func isPlatformTenant(tenantID string) bool {
	platformMutex.RLock()
	defer platformMutex.RUnlock()
	return platformTenant != "" && tenantID == platformTenant
}

// BuildPersonCaller answers operator for a person of the platform tenant and person for everybody else. userTenant is
// the organization of the person and appTenant the one of the application, the tid of the token.
func BuildPersonCaller(userTenant string, appTenant string) string {
	if userTenant == appTenant && isPlatformTenant(appTenant) {
		return string(auth.CallerOperator)
	}
	return string(auth.CallerPerson)
}

// BuildAppCaller answers app or, for the application Kagi keeps for a service of Kumi, service:<name>. Such an
// application exists only in the platform tenant.
func BuildAppCaller(service string, appTenant string) (string, error) {
	if service == "" {
		return string(auth.CallerApp), nil
	}
	if !isPlatformTenant(appTenant) {
		return "", errors.New("kumi: only the platform tenant has the application of a service")
	}
	caller, err := auth.BuildServiceCaller(service)
	if err != nil {
		return "", fmt.Errorf("kumi: %w", err)
	}
	return string(caller), nil
}
