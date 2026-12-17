package kumi

import (
	"os"
	"strconv"
	"strings"
)

const (
	privateMessagingHostsEnv = "KAGI_MESSAGING_PRIVATE_HOSTS"
	messagingKeyMarker       = "-msg-"
	minLengthOptionPrefix    = "KumiMinLength:"
)

// AllowsPrivateMessagingHosts says whether a tenant's SMTP server or SMS gateway may be on a private network
// (ADR 14 §1): true in BYOC and in tests, false in the SaaS, where a tenant must not reach the intranet.
func AllowsPrivateMessagingHosts() bool {
	allowed, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(privateMessagingHostsEnv)))
	return err == nil && allowed
}

// IsMessagingProviderName says whether a provider of the identity provider is a tenant's email or SMS provider.
func IsMessagingProviderName(name string) bool {
	return strings.Contains(name, messagingKeyMarker)
}

// BuildMinLengthOption is the password option that carries the tenant's minimum length (ADR 14 §4); the identity
// provider ignores options it does not know.
func BuildMinLengthOption(n int) string {
	return minLengthOptionPrefix + strconv.Itoa(n)
}

// ReadMinLength answers the minimum length of the options, or 0 when they carry none.
func ReadMinLength(options []string) int {
	for _, option := range options {
		if value, ok := strings.CutPrefix(option, minLengthOptionPrefix); ok {
			if n, err := strconv.Atoi(value); err == nil {
				return n
			}
		}
	}
	return 0
}
