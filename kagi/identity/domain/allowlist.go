package domain

import (
	"fmt"
	"net"
	"strings"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
)

// AllowlistKey says whom an allowlist entry lets in: the tenant's people at the console, or its apps (ADR 32).
type AllowlistKey string

const (
	AllowlistConsole AllowlistKey = "console"
	AllowlistAPI     AllowlistKey = "api"

	maxAllowlistEntries = 100
	// The shortest prefixes an entry takes, so no entry opens a large part of the internet.
	minIPv4Prefix = 8
	minIPv6Prefix = 32
)

type AllowlistEntry struct {
	CIDR  string
	Label string
	Key   AllowlistKey
}

// IPAllowlist are the networks a tenant's people and apps reach Kagi from; a key without entries lets every IP in.
type IPAllowlist []AllowlistEntry

// NormalizeAllowlist checks the entries and answers them with each CIDR in its network form.
func NormalizeAllowlist(entries IPAllowlist) (IPAllowlist, error) {
	if len(entries) > maxAllowlistEntries {
		return nil, invalidEntry("entries", fmt.Sprintf("at most %d entries", maxAllowlistEntries))
	}
	out := make(IPAllowlist, 0, len(entries))
	for i, e := range entries {
		field := fmt.Sprintf("entries[%d]", i)
		if e.Key != AllowlistConsole && e.Key != AllowlistAPI {
			return nil, invalidEntry(field+".key", "must be console or api")
		}
		_, network, err := net.ParseCIDR(strings.TrimSpace(e.CIDR))
		if err != nil {
			return nil, invalidEntry(field+".cidr", "must be a CIDR, such as 203.0.113.0/24")
		}
		ones, bits := network.Mask.Size()
		if (bits == 32 && ones < minIPv4Prefix) || (bits == 128 && ones < minIPv6Prefix) {
			return nil, invalidEntry(field+".cidr", fmt.Sprintf("the prefix must be at least /%d for IPv4 and /%d for IPv6", minIPv4Prefix, minIPv6Prefix))
		}
		out = append(out, AllowlistEntry{CIDR: network.String(), Label: strings.TrimSpace(e.Label), Key: e.Key})
	}
	return out, nil
}

// Allows says ip may come in under key.
func (l IPAllowlist) Allows(key AllowlistKey, ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	listed := false
	for _, e := range l {
		if e.Key != key {
			continue
		}
		listed = true
		if _, network, err := net.ParseCIDR(e.CIDR); err == nil && parsed != nil && network.Contains(parsed) {
			return true
		}
	}
	return !listed
}

func invalidEntry(field, message string) error {
	return errs.New(errs.ValidationFailed, "the request has invalid fields").
		WithFields(errs.FieldError{Field: field, Code: errs.InvalidField.Code, Message: message})
}
