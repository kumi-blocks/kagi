package dns_test

import (
	"context"
	"slices"
	"testing"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/dns"
	"github.com/kumi-blocks/kagi/kagi/identity/adapters/dns/dnstest"
)

func TestKumiResolverReadsTheTXTRecordsOfTheConfiguredServer(t *testing.T) {
	server := dnstest.Start(t)
	server.SetTXT("_kumi-challenge.acme.test", "v=spf1 -all", "kumi-verify=abc")
	resolver := dns.NewResolver(server.Addr)

	records, err := resolver.LookupTXT(context.Background(), "_kumi-challenge.acme.test")
	if err != nil || !slices.Equal(records, []string{"v=spf1 -all", "kumi-verify=abc"}) {
		t.Fatalf("records = %v, %v", records, err)
	}
}

func TestKumiResolverAnswersNoRecordsForAMissingName(t *testing.T) {
	server := dnstest.Start(t)
	resolver := dns.NewResolver(server.Addr)

	records, err := resolver.LookupTXT(context.Background(), "_kumi-challenge.missing.test")
	if err != nil || len(records) != 0 {
		t.Fatalf("records = %v, %v", records, err)
	}
}
