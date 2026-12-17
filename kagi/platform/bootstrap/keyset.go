package bootstrap

import (
	"context"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/kumi-blocks/libs/kumi-auth/go/auth"
	"github.com/kumi-blocks/libs/kumi-core/go/clock"
)

const (
	keySetMaxAge      = 10 * time.Minute
	keySetMinWait     = time.Second
	keySetMaxCachedAt = 24 * time.Hour
)

// processKeySet reads the access token keys from the identity provider in the same process (the JWKS of
// /.well-known/access-token-jwks), with no HTTP call: Kagi's API verifies the tokens of its own fork.
type processKeySet struct {
	load  func() (jose.JSONWebKeySet, error)
	clock clock.Clock

	mu       sync.Mutex
	keys     jose.JSONWebKeySet
	loadedAt time.Time
}

func newProcessKeySet(load func() (jose.JSONWebKeySet, error), c clock.Clock) *processKeySet {
	return &processKeySet{load: load, clock: c}
}

func (s *processKeySet) FindKey(ctx context.Context, kid string, alg jose.SignatureAlgorithm) (jose.JSONWebKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	stale := now.Sub(s.loadedAt) > keySetMaxAge
	if stale || (len(s.keys.Key(kid)) == 0 && now.Sub(s.loadedAt) > keySetMinWait) {
		if err := s.reload(now); err != nil && (s.loadedAt.IsZero() || now.Sub(s.loadedAt) > keySetMaxCachedAt) {
			return jose.JSONWebKey{}, auth.ErrKeysUnavailable
		}
	}
	for _, key := range s.keys.Key(kid) {
		if key.Algorithm == string(alg) {
			return key, nil
		}
	}
	return jose.JSONWebKey{}, auth.ErrUnknownKey
}

// Refresh reloads the keys on a key rotation event.
func (s *processKeySet) Refresh(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reload(s.clock.Now())
}

func (s *processKeySet) reload(now time.Time) error {
	keys, err := s.load()
	if err != nil {
		return err
	}
	s.keys, s.loadedAt = keys, now
	return nil
}
