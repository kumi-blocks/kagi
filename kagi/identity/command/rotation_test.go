package command_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-keys/go/keys"
	"github.com/kumi-blocks/libs/kumi-keys/go/keys/keystest"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

const (
	ring     = "kumi-token-signing"
	certName = "cert-kumi"
	delay    = 15 * time.Minute
	retire   = 10 * time.Minute

	idTokenRing = "kumi-token-signing-id-token"
)

type rotationEnv struct {
	identitytest.Env
	fake   *keystest.Fake
	rotate *command.RotateSigningKey
}

func newRotationEnv(t *testing.T, interval time.Duration) rotationEnv {
	t.Helper()
	env := newEnv()
	fake := keystest.New()
	fake.SetNow(env.Clock.Now)
	if err := fake.EnsureRing(context.Background(), idTokenRing, keys.ES256); err != nil {
		t.Fatal(err)
	}
	rotate := command.NewRotateSigningKey(env.Deps, fake, env.Store, command.RotationSettings{Ring: ring, CertName: certName, ActivationDelay: delay, Interval: interval, RetireAfter: retire, IDTokenRing: idTokenRing})
	return rotationEnv{Env: env, fake: fake, rotate: rotate}
}

func (e rotationEnv) run(t *testing.T) domain.SigningCert {
	t.Helper()
	if err := e.rotate.Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	return e.Directory.Certs[certName]
}

func (e rotationEnv) listKIDs(t *testing.T) []string {
	t.Helper()
	versions, err := e.fake.ListVersions(context.Background(), ring)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(versions))
	for _, v := range versions {
		out = append(out, v.KID)
	}
	return out
}

func TestRotationPrepublishesThenSwaps(t *testing.T) {
	e := newRotationEnv(t, 0)
	cert := e.run(t)
	v1 := e.listKIDs(t)[0]
	if cert.KeyReference != v1 || cert.PreviousKeyID != "" {
		t.Fatalf("bootstrap cert = %+v", cert)
	}
	if cert = e.run(t); cert.KeyReference != v1 {
		t.Fatal("a run without a new version must change nothing")
	}

	created, err := e.fake.Rotate(context.Background(), ring)
	if err != nil {
		t.Fatal(err)
	}
	cert = e.run(t)
	if cert.KeyReference != v1 || cert.PreviousKeyID != created.KID {
		t.Fatalf("pre-published cert = %+v", cert)
	}
	if len(e.Store.Rotations) != 1 {
		t.Fatalf("rotations = %+v", e.Store.Rotations)
	}
	event := e.Store.Rotations[0]
	if event.KID != created.KID || event.PreviousKID != v1 || !event.ActivatesAt.Equal(identitytest.Start.Add(delay)) || event.TenantID != identitytest.PlatformID {
		t.Fatalf("event = %+v", event)
	}

	e.expectSwapAfterDelay(t, v1, created.KID)
}

func (e rotationEnv) expectSwapAfterDelay(t *testing.T, current, next string) {
	t.Helper()
	e.Clock.Advance(delay - time.Second)
	if cert := e.run(t); cert.KeyReference != current {
		t.Fatal("swapped before the activation delay")
	}
	e.Clock.Advance(time.Second)
	if cert := e.run(t); cert.KeyReference != next || cert.PreviousKeyID != current {
		t.Fatalf("swapped cert = %+v", cert)
	}
	if len(e.Store.Rotations) != 1 {
		t.Fatal("the event is published once, at pre-publication")
	}
	want := []string{"signing_key.activated:success", "signing_key.prepublished:success", "signing_key.activated:success"}
	if got := e.Store.ListActions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v", got)
	}
}

func TestTheFirstStartCreatesTheCertAndARestartDoesNotAskTheKeyPort(t *testing.T) {
	e := newRotationEnv(t, 0)
	if err := e.rotate.EnsureCert(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cert := e.Directory.Certs[certName]; cert.KeyReference != e.listKIDs(t)[0] {
		t.Fatalf("cert = %+v", cert)
	}
	e.fake.SetUnavailable(true)
	if err := e.rotate.EnsureCert(context.Background()); err != nil {
		t.Fatalf("a restart asked the key port: %v", err)
	}
}

func TestRotationAsksForANewVersionOnTheInterval(t *testing.T) {
	e := newRotationEnv(t, time.Hour)
	e.run(t)
	e.Clock.Advance(59 * time.Minute)
	e.run(t)
	if n := len(e.listKIDs(t)); n != 1 {
		t.Fatalf("rotated early: %d versions", n)
	}
	e.Clock.Advance(time.Minute)
	e.run(t)
	kids := e.listKIDs(t)
	if len(kids) != 2 {
		t.Fatalf("want a new version, got %v", kids)
	}
	if cert := e.run(t); cert.PreviousKeyID != kids[1] {
		t.Fatalf("the next run pre-publishes it: %+v", cert)
	}
}

type rejectingSigner struct{ keys.Signer }

func (rejectingSigner) Rotate(context.Context, string) (keys.SigningKeyVersion, error) {
	return keys.SigningKeyVersion{}, keys.Rejectf("local provider does not rotate")
}

func TestRotationWithALocalKeyWaitsForTheOperator(t *testing.T) {
	e := newRotationEnv(t, time.Minute)
	rotate := command.NewRotateSigningKey(e.Deps, rejectingSigner{e.fake}, e.Store, command.RotationSettings{Ring: ring, CertName: certName, ActivationDelay: delay, Interval: time.Minute})
	if err := rotate.Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.Clock.Advance(time.Hour)
	if err := rotate.Execute(context.Background()); err != nil {
		t.Fatalf("a rejected rotation is not an error: %v", err)
	}
}

func TestRotationFailsWhenTheKeyPortIsDown(t *testing.T) {
	e := newRotationEnv(t, 0)
	e.fake.SetUnavailable(true)
	if err := e.rotate.Execute(context.Background()); err == nil {
		t.Fatal("want the key port error")
	}
}

func TestRotationRecordsAPrepublicationThatDidNotCommit(t *testing.T) {
	e := newRotationEnv(t, 0)
	e.run(t)
	created, err := e.fake.Rotate(context.Background(), ring)
	if err != nil {
		t.Fatal(err)
	}
	e.Store.FailWrites = errors.New("database down")
	if err = e.rotate.Execute(context.Background()); err == nil {
		t.Fatal("want the database error")
	}
	if e.Directory.Certs[certName].PreviousKeyID != created.KID || len(e.Store.Rotations) != 0 {
		t.Fatal("the key is published in the identity provider but not recorded")
	}
	e.Store.FailWrites = nil
	e.run(t)
	if len(e.Store.Rotations) != 1 || e.Store.Rotations[0].KID != created.KID {
		t.Fatalf("the next run announces it: %+v", e.Store.Rotations)
	}
	e.expectSwapAfterDelay(t, e.listKIDs(t)[0], created.KID)
}

func TestRotationKeepsTheRetiringKeyPublishedUntilItsTokensExpire(t *testing.T) {
	e := newRotationEnv(t, 0)
	v1 := e.run(t).KeyReference
	v2, err := e.fake.Rotate(context.Background(), ring)
	if err != nil {
		t.Fatal(err)
	}
	e.run(t)
	e.Clock.Advance(delay)
	if cert := e.run(t); cert.KeyReference != v2.KID || cert.PreviousKeyID != v1 {
		t.Fatalf("activated cert = %+v", cert)
	}

	v3, err := e.fake.Rotate(context.Background(), ring)
	if err != nil {
		t.Fatal(err)
	}
	e.Clock.Advance(retire - time.Second)
	if cert := e.run(t); cert.PreviousKeyID != v1 {
		t.Fatalf("v1 left the JWKS while its tokens still live: %+v", cert)
	}
	e.Clock.Advance(time.Second)
	if cert := e.run(t); cert.KeyReference != v2.KID || cert.PreviousKeyID != v3.KID {
		t.Fatalf("v3 is pre-published once v1 retired: %+v", cert)
	}
}

func TestRotationRotatesTheIDTokenRingOnTheInterval(t *testing.T) {
	e := newRotationEnv(t, time.Hour)
	countIDTokenKeys := func() int {
		versions, err := e.fake.ListVersions(context.Background(), idTokenRing)
		if err != nil {
			t.Fatal(err)
		}
		return len(versions)
	}
	e.run(t)
	e.Clock.Advance(59 * time.Minute)
	e.run(t)
	if n := countIDTokenKeys(); n != 1 {
		t.Fatalf("rotated early: %d versions", n)
	}
	e.Clock.Advance(time.Minute)
	e.run(t)
	if n := countIDTokenKeys(); n != 2 {
		t.Fatalf("want a new id token version, got %d", n)
	}
}

func TestRotationOfTheIDTokenRingWaitsForTheOperatorOfALocalKey(t *testing.T) {
	env := newEnv()
	fake := keystest.New()
	fake.SetNow(env.Clock.Now)
	if err := fake.EnsureRing(context.Background(), idTokenRing, keys.ES256); err != nil {
		t.Fatal(err)
	}
	rotate := command.NewRotateSigningKey(env.Deps, rejectingSigner{fake}, env.Store, command.RotationSettings{Ring: ring, CertName: certName, ActivationDelay: delay, Interval: time.Minute, RetireAfter: retire, IDTokenRing: idTokenRing})
	if err := rotate.Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.Clock.Advance(time.Hour)
	if err := rotate.Execute(context.Background()); err != nil {
		t.Fatalf("a provider that does not rotate must not fail the worker: %v", err)
	}
}
