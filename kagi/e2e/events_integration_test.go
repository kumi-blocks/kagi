//go:build integration

package e2e

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-auth/go/revocation"
	"github.com/kumi-blocks/libs/kumi-auth/go/rotation"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	"github.com/kumi-blocks/libs/kumi-testkit/go/kafkatest"
	"github.com/twmb/franz-go/pkg/kgo"
)

// watchedProduct verifies like a product that runs the kumi-auth watchers on the fork's Redpanda. Its key set never
// fetches the JWKS again by itself, so it takes a new key only from kagi.key.rotated.v1, and it refuses a revoked
// token only from kagi.access.revoked.v1: both must go from the fork's outbox through its relay (ADR 25).
type watchedProduct struct {
	verifier *auth.Verifier
}

func startWatchedProduct(t *testing.T, f startedFork) watchedProduct {
	t.Helper()
	return watchedProduct{verifier: startWatchedVerifier(t, f, "kura")}
}

func startWatchedVerifier(t *testing.T, f startedFork, audience string, opts ...auth.VerifierOption) *auth.Verifier {
	t.Helper()
	keys := auth.NewRemoteKeySet(f.idp+"/.well-known/access-token-jwks", auth.WithRefresh(time.Hour, time.Hour))
	revocations := revocation.NewRegistry(revocation.DefaultLookback)
	verifier, err := auth.NewVerifier(keys, f.idp, audience, 30*time.Second, append(opts, auth.WithRevocations(revocations))...)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	rotations, err := rotation.NewWatcher(rotation.WatcherConfig{Brokers: f.broker.Seeds, Logger: logger}, keys)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := revocation.NewWatcher(revocation.WatcherConfig{Brokers: f.broker.Seeds, Logger: logger}, revocations)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() { _ = rotations.Run(ctx); done <- struct{}{} }()
	go func() { _ = revoked.Run(ctx); done <- struct{}{} }()
	t.Cleanup(func() {
		cancel()
		<-done
		<-done
	})
	waitFor(t, "the revocation watcher to catch up", func() error { return revoked.Ready(ctx) })
	return verifier
}

func (p watchedProduct) accept(t *testing.T, token string) {
	t.Helper()
	waitFor(t, "the product to accept the token", func() error {
		_, err := p.verifier.Verify(context.Background(), token)
		return err
	})
}

func (p watchedProduct) refuseAsRevoked(t *testing.T, token string) {
	t.Helper()
	waitFor(t, "the product to refuse the revoked token", func() error {
		_, err := p.verifier.Verify(context.Background(), token)
		if err == nil || !strings.Contains(err.Error(), "token revoked") {
			return errNotYet
		}
		return nil
	})
}

var errNotYet = errors.New("not yet")

func waitFor(t *testing.T, what string, check func() error) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("waited a minute for %s: %v", what, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// checkPublished waits for the relay to publish eventType on topic for the tenant, with the source of the fork.
func checkPublished(t *testing.T, f startedFork, topic, eventType string, tenant ids.UUID) {
	t.Helper()
	client, err := kgo.NewClient(kgo.SeedBrokers(f.broker.Seeds...), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for {
		fetches := client.PollFetches(ctx)
		if ctx.Err() != nil {
			t.Fatalf("no %s published on %s for tenant %s", eventType, topic, tenant)
		}
		for _, record := range fetches.Records() {
			headers := kafkatest.ReadHeaders(record)
			if headers[cloudevent.HeaderType] == eventType && headers[cloudevent.HeaderTenantID] == tenant.String() {
				if headers[cloudevent.HeaderSource] != cloudevent.BuildSource("kagi") {
					t.Fatalf("%s source = %q", eventType, headers[cloudevent.HeaderSource])
				}
				return
			}
		}
	}
}
