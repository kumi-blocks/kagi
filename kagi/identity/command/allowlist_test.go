package command_test

import (
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"

	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func TestReplaceIPAllowlistNormalizesAndAudits(t *testing.T) {
	env := newEnv()
	uc := command.NewReplaceIPAllowlist(env.Deps)

	saved, err := uc.Execute(tenantCtx(), command.ReplaceIPAllowlistInput{Actor: withMFA(admin), Allowlist: domain.IPAllowlist{
		{CIDR: "203.0.113.9/24", Label: " office ", Key: domain.AllowlistConsole},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if saved[0].CIDR != "203.0.113.0/24" || saved[0].Label != "office" || len(env.Directory.Allowlists[identitytest.TenantID]) != 1 {
		t.Fatalf("saved = %+v", saved)
	}
	last := env.Store.Audit[len(env.Store.Audit)-1]
	if last.Action != domain.ActionAllowlistUpdated || last.TargetID != "ip_allowlist" {
		t.Fatalf("audit = %+v", last)
	}
}

func TestReplaceIPAllowlistRefusals(t *testing.T) {
	env := newEnv()
	uc := command.NewReplaceIPAllowlist(env.Deps)
	app := domain.Actor{Subject: "tid.erp", ClientID: "tid.erp", Channel: domain.ChannelAPI, IP: "198.51.100.4"}
	cases := map[string]struct {
		in   command.ReplaceIPAllowlistInput
		code errs.Definition
	}{
		"not a cidr":    {command.ReplaceIPAllowlistInput{Actor: withMFA(admin), Allowlist: domain.IPAllowlist{{CIDR: "203.0.113.9", Key: domain.AllowlistConsole}}}, errs.ValidationFailed},
		"too wide":      {command.ReplaceIPAllowlistInput{Actor: withMFA(admin), Allowlist: domain.IPAllowlist{{CIDR: "0.0.0.0/0", Key: domain.AllowlistAPI}}}, errs.ValidationFailed},
		"unknown key":   {command.ReplaceIPAllowlistInput{Actor: withMFA(admin), Allowlist: domain.IPAllowlist{{CIDR: "203.0.113.0/24", Key: "vpn"}}}, errs.ValidationFailed},
		"no mfa":        {command.ReplaceIPAllowlistInput{Actor: admin, Allowlist: domain.IPAllowlist{{CIDR: "203.0.113.0/24", Key: domain.AllowlistConsole}}}, domain.ErrMFARequired},
		"app locks out": {command.ReplaceIPAllowlistInput{Actor: app, Allowlist: domain.IPAllowlist{{CIDR: "203.0.113.0/24", Key: domain.AllowlistAPI}}}, domain.ErrAllowlistLocksOut},
	}
	for name, c := range cases {
		if _, err := uc.Execute(tenantCtx(), c.in); !errs.HasCode(err, c.code) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := uc.Execute(tenantCtx(), command.ReplaceIPAllowlistInput{Actor: app, Allowlist: domain.IPAllowlist{{CIDR: "198.51.100.0/24", Key: domain.AllowlistAPI}}}); err != nil {
		t.Fatalf("an app keeping its own IP = %v", err)
	}
}

// TestSignInRefusesAnIPOutOfTheConsoleAllowlist follows ADR 32: the browser's IP is the assertion's client_ip.
func TestSignInRefusesAnIPOutOfTheConsoleAllowlist(t *testing.T) {
	env := newSignInEnv(t, identitytest.SignInPerson{Account: domain.SignInAccount{MFAEnrolled: true}})
	env.Directory.Allowlists[identitytest.TenantID] = domain.IPAllowlist{
		{CIDR: "203.0.113.0/24", Key: domain.AllowlistConsole},
		{CIDR: "198.51.100.0/24", Key: domain.AllowlistAPI},
	}

	_, err := env.signIn(anaEmail, anaPassword, browser)
	expectCode(t, err, domain.ErrIPNotAllowed)
	if env.countAudit(domain.ActionSignInFailed, domain.ResultFailure) != 1 {
		t.Fatal("refusal not audited")
	}
	step, err := env.signIn(anaEmail, anaPassword, domain.SignInClient{IP: "203.0.113.20", UserAgent: "Firefox"})
	if err != nil || step.Next != domain.SignInStageMFA {
		t.Fatalf("from the office = %+v, %v", step, err)
	}
}
