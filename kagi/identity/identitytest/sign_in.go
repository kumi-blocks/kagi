package identitytest

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

// Passcode is the one TOTP passcode the fake authority accepts.
const Passcode = "123456"

// SignInPerson is a person the fake authority signs in.
type SignInPerson struct {
	Account          domain.SignInAccount
	Email            string
	Password         string
	MustChange       bool
	TemporaryExpired bool
	Disabled         bool
	RecoveryCodes    []string
}

// SignIn is a fake sign-in authority over People; Codes keeps the code requests in order.
type SignIn struct {
	mu     sync.Mutex
	People []*SignInPerson
	Codes  []domain.SignInCodeRequest
}

var _ domain.SignInAuthority = (*SignIn)(nil)

func NewSignIn() *SignIn { return &SignIn{} }

func (s *SignIn) AddPerson(person SignInPerson) *SignInPerson {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &person
	s.People = append(s.People, p)
	return p
}

func (s *SignIn) findPeople(email string) []*SignInPerson {
	var found []*SignInPerson
	for _, p := range s.People {
		if domain.NormalizeEmail(p.Email) == domain.NormalizeEmail(email) {
			found = append(found, p)
		}
	}
	return found
}

func (s *SignIn) findPerson(account domain.SignInAccount) (*SignInPerson, error) {
	for _, p := range s.People {
		if p.Account.TenantID == account.TenantID && p.Account.UserID == account.UserID {
			return p, nil
		}
	}
	return nil, errs.New(errs.NotFound, "person not found")
}

func (s *SignIn) FindSignInAccounts(_ context.Context, email string) ([]domain.SignInAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var accounts []domain.SignInAccount
	for _, p := range s.findPeople(email) {
		accounts = append(accounts, p.Account)
	}
	return accounts, nil
}

func (s *SignIn) CheckSignInPassword(_ context.Context, email, password string) (domain.SignInCheck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	people := s.findPeople(email)
	var accounts []domain.SignInAccount
	for _, p := range people {
		accounts = append(accounts, p.Account)
	}
	switch {
	case len(people) == 0:
		return domain.SignInCheck{Reason: domain.SignInReasonUnknownEmail}, nil
	case len(people) > 1:
		return domain.SignInCheck{Accounts: accounts, Reason: domain.SignInReasonAmbiguousEmail}, nil
	case people[0].Disabled:
		return domain.SignInCheck{Accounts: accounts, Reason: domain.SignInReasonDisabled}, nil
	case people[0].Password != password:
		return domain.SignInCheck{Accounts: accounts, Reason: domain.SignInReasonWrongPassword}, nil
	case people[0].TemporaryExpired:
		return domain.SignInCheck{Accounts: accounts, Reason: domain.SignInReasonTemporaryExpired}, nil
	}
	return domain.SignInCheck{Accounts: accounts, MustChangePassword: people[0].MustChange}, nil
}

func (s *SignIn) FindSignInAccount(_ context.Context, tenantID, userID ids.UUID) (domain.SignInAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.findPerson(domain.SignInAccount{TenantID: tenantID, UserID: userID})
	if err != nil {
		return domain.SignInAccount{}, err
	}
	return p.Account, nil
}

func (s *SignIn) ChangeSignInPassword(_ context.Context, account domain.SignInAccount, newPassword string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.findPerson(account)
	if err != nil {
		return "", err
	}
	if newPassword == p.Password {
		return "the new password must differ from the current one", nil
	}
	p.Password, p.MustChange = newPassword, false
	return "", nil
}

func (s *SignIn) StartTotpSetup(_ context.Context, account domain.SignInAccount) (domain.TotpSetup, error) {
	secret := "SECRET" + account.UserID.String()
	return domain.TotpSetup{Secret: secret, OtpauthURL: "otpauth://totp/kumi?secret=" + secret, SealedSecret: []byte("sealed-" + secret)}, nil
}

func (s *SignIn) ConfirmTotpSetup(_ context.Context, account domain.SignInAccount, sealedSecret []byte, passcode string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.findPerson(account)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(sealedSecret, []byte("sealed-")) || passcode != Passcode {
		return nil, errs.New(domain.ErrMfaFailed, "")
	}
	p.Account.MFAEnrolled = true
	p.RecoveryCodes = []string{"recovery-" + account.UserID.String()}
	return slices.Clone(p.RecoveryCodes), nil
}

func (s *SignIn) VerifySignInMFA(_ context.Context, account domain.SignInAccount, passcode, recoveryCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.findPerson(account)
	if err != nil {
		return err
	}
	if passcode != "" && passcode == Passcode {
		return nil
	}
	if i := slices.Index(p.RecoveryCodes, recoveryCode); recoveryCode != "" && i >= 0 {
		p.RecoveryCodes = slices.Delete(p.RecoveryCodes, i, i+1)
		return nil
	}
	return errs.New(domain.ErrMfaFailed, "")
}

func (s *SignIn) IssueSignInCode(_ context.Context, req domain.SignInCodeRequest) (domain.SignInCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Codes = append(s.Codes, req)
	return domain.SignInCode{Code: fmt.Sprintf("code-%d", len(s.Codes)), ClientID: req.Account.TenantID.String() + ".console"}, nil
}

// SignIns keeps the flows and the attempts in memory; like the real table, writes need a tenant in the context.
type SignIns struct {
	mu       sync.Mutex
	Flows    map[string]domain.SignInFlow
	Attempts []domain.SignInAttempt
}

var _ domain.SignInRepository = (*SignIns)(nil)

func NewSignIns() *SignIns { return &SignIns{Flows: map[string]domain.SignInFlow{}} }

func (r *SignIns) SaveSignInFlow(ctx context.Context, flow domain.SignInFlow) error {
	if _, err := tenancy.Require(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Flows[string(flow.IDHash)] = flow
	return nil
}

func (r *SignIns) FindSignInFlow(_ context.Context, idHash []byte, now time.Time) (domain.SignInFlow, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	flow, ok := r.Flows[string(idHash)]
	if !ok || !now.Before(flow.ExpiresAt) {
		return domain.SignInFlow{}, errs.New(errs.NotFound, "flow not found")
	}
	return flow, nil
}

func (r *SignIns) ConsumeSignInFlow(ctx context.Context, idHash []byte, now time.Time) (domain.SignInFlow, error) {
	flow, err := r.FindSignInFlow(ctx, idHash, now)
	if err != nil {
		return domain.SignInFlow{}, err
	}
	return flow, r.DeleteSignInFlow(ctx, idHash)
}

func (r *SignIns) IncrementSignInFlowAttempts(ctx context.Context, idHash []byte) (int, error) {
	if _, err := tenancy.Require(ctx); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	flow, ok := r.Flows[string(idHash)]
	if !ok {
		return 0, errs.New(errs.NotFound, "flow not found")
	}
	flow.Attempts++
	r.Flows[string(idHash)] = flow
	return flow.Attempts, nil
}

func (r *SignIns) DeleteSignInFlow(ctx context.Context, idHash []byte) error {
	if _, err := tenancy.Require(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.Flows[string(idHash)]; !ok {
		return errs.New(errs.NotFound, "flow not found")
	}
	delete(r.Flows, string(idHash))
	return nil
}

func (r *SignIns) RecordSignInAttempt(ctx context.Context, attempt domain.SignInAttempt) error {
	if _, err := tenancy.Require(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Attempts = append(r.Attempts, attempt)
	return nil
}

func (r *SignIns) CountSignInAttempts(_ context.Context, kind domain.SignInKeyKind, keyHash []byte, since time.Time, onlyFailed bool) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, a := range r.Attempts {
		if a.Kind == kind && bytes.Equal(a.KeyHash, keyHash) && !a.AttemptedAt.Before(since) && (a.Failed || !onlyFailed) {
			count++
		}
	}
	return count, nil
}

func (r *SignIns) ClearSignInFailures(ctx context.Context, kind domain.SignInKeyKind, keyHash []byte) error {
	if _, err := tenancy.Require(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Attempts = slices.DeleteFunc(r.Attempts, func(a domain.SignInAttempt) bool {
		return a.Kind == kind && bytes.Equal(a.KeyHash, keyHash) && a.Failed
	})
	return nil
}

func (r *SignIns) DeleteExpiredSignIns(ctx context.Context, now, attemptsBefore time.Time) (int64, error) {
	if _, err := tenancy.Require(ctx); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var deleted int64
	for key, flow := range r.Flows {
		if !now.Before(flow.ExpiresAt) {
			delete(r.Flows, key)
			deleted++
		}
	}
	before := len(r.Attempts)
	r.Attempts = slices.DeleteFunc(r.Attempts, func(a domain.SignInAttempt) bool { return a.AttemptedAt.Before(attemptsBefore) })
	return deleted + int64(before-len(r.Attempts)), nil
}
