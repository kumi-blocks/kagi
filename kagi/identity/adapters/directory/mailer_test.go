package directory

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/object"
)

var kumiSMTP = domain.EmailSettings{
	Host: "smtp.kumi.test", Port: 465, Username: "kagi", Password: "secret", FromAddress: "no-reply@kumi.test", FromName: "Kumi",
	TLS: domain.TLSImplicit,
}

func TestMailerOffSendsNothing(t *testing.T) {
	m := NewMailer(ResetEmailOff, kumiSMTP, ids.Nil, slog.New(slog.DiscardHandler))
	if sends, err := m.HasProvider(context.Background()); sends || err != nil {
		t.Fatalf("sends = %v, err = %v", sends, err)
	}
	for name, send := range map[string]func(context.Context, domain.EmailMessage) error{"in background": m.SendInBackground, "waiting": m.Send} {
		if err := send(context.Background(), domain.EmailMessage{To: "ana@acme.test"}); !errs.HasCode(err, errs.NotFound) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestMailerSendsInBackgroundThroughKumisSMTPServer(t *testing.T) {
	m := NewMailer(ResetEmailEnv, kumiSMTP, ids.Nil, slog.New(slog.DiscardHandler))
	type delivery struct {
		provider *object.Provider
		email    domain.EmailMessage
	}
	delivered := make(chan delivery, 1)
	release := make(chan struct{})
	m.send = func(provider *object.Provider, email domain.EmailMessage) error {
		<-release
		delivered <- delivery{provider, email}
		return errors.New("refused")
	}

	if sends, err := m.HasProvider(context.Background()); !sends || err != nil {
		t.Fatalf("sends = %v, err = %v", sends, err)
	}
	email := domain.BuildPasswordResetEmail("ana@acme.test", "https://console.kumi.test/reset-password#token=t", 30*time.Minute)
	if err := m.SendInBackground(context.Background(), email); err != nil {
		t.Fatal(err)
	}
	close(release)
	got := <-delivered
	p := got.provider
	if p.Owner != adminOwner || p.Name != ownProviderName || p.Category != categoryEmail || p.Type != typeSMTP || p.Host != "smtp.kumi.test" ||
		p.Port != 465 || p.ClientId != "kagi" || p.ClientSecret != "secret" || p.ClientId2 != "no-reply@kumi.test" || p.ClientSecret2 != "Kumi" ||
		p.SslMode != sslImplicit {
		t.Fatalf("provider = %+v", p)
	}
	if got.email != email {
		t.Fatalf("email = %+v", got.email)
	}
}

func TestMailerWaitsForTheAnswerOfTheServerUpToALimit(t *testing.T) {
	m := NewMailer(ResetEmailEnv, kumiSMTP, ids.Nil, slog.New(slog.DiscardHandler))
	message := domain.EmailMessage{To: "ana@acme.test"}
	refused := errors.New("refused")
	for _, want := range []error{nil, refused} {
		m.send = func(*object.Provider, domain.EmailMessage) error { return want }
		if err := m.Send(context.Background(), message); !errors.Is(err, want) {
			t.Fatalf("err = %v, want %v", err, want)
		}
	}
	release := make(chan struct{})
	defer close(release)
	m.timeout = 20 * time.Millisecond
	m.send = func(*object.Provider, domain.EmailMessage) error {
		<-release
		return nil
	}
	if err := m.Send(context.Background(), message); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a server that hangs = %v", err)
	}
}
