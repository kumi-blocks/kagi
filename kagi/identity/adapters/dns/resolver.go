// Package dns reads the TXT records that prove the tenants' email domains (ADR 34 point 6).
package dns

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const lookupTimeout = 5 * time.Second

var _ domain.DNSResolver = (*Resolver)(nil)

// Resolver asks the system's resolver or, with a server, only that one: an installation whose own DNS does not see
// the public zones points it at a public resolver, and the tests at a fake.
type Resolver struct {
	resolver *net.Resolver
}

func NewResolver(server string) *Resolver {
	if server == "" {
		return &Resolver{resolver: net.DefaultResolver}
	}
	dialer := &net.Dialer{Timeout: lookupTimeout}
	return &Resolver{resolver: &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, server)
		},
	}}
}

func (r *Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	records, err := r.resolver.LookupTXT(ctx, name)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, nil
	}
	return records, err
}
