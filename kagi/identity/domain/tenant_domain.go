package domain

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

type DomainStatus string //nolint:revive // of the internet domain a tenant proves it owns

const (
	DomainPending  DomainStatus = "pending"
	DomainVerified DomainStatus = "verified"
	DomainLost     DomainStatus = "lost"
)

const (
	DomainChallengeLabel  = "_kumi-challenge"
	domainChallengePrefix = "kumi-verify="
	// MaxDomainFailedChecks is how many daily checks in a row a verified domain fails before it is lost (ADR 34).
	MaxDomainFailedChecks = 3
)

var domainNamePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// DefaultPublicEmailDomains are the email domains anyone signs up to, which no tenant may claim (ADR 34 point 6).
var DefaultPublicEmailDomains = []string{
	"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
	"icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "mail.com",
	"zoho.com", "yandex.com", "uol.com.br", "bol.com.br", "terra.com.br", "ig.com.br", "yahoo.com.br", "hotmail.com.br",
	"outlook.com.br",
}

// TenantDomain is an email domain a tenant claims; it ties the people of the domain to the tenant's SSO only once
// the TXT record of its token proves the tenant runs the domain's DNS.
type TenantDomain struct {
	TenantID      ids.UUID
	Domain        string
	Token         string
	Status        DomainStatus
	FailedChecks  int
	VerifiedAt    *time.Time
	LastCheckedAt *time.Time
	CreatedAt     time.Time
}

// ChallengeName is the DNS name of the TXT record that proves the domain.
func (d TenantDomain) ChallengeName() string { return DomainChallengeLabel + "." + d.Domain }

// ChallengeValue is the text of the TXT record that proves the domain.
func (d TenantDomain) ChallengeValue() string { return domainChallengePrefix + d.Token }

// HasChallenge says whether one of the TXT records of the challenge name is the domain's.
func (d TenantDomain) HasChallenge(records []string) bool {
	want := []byte(d.ChallengeValue())
	return slices.ContainsFunc(records, func(r string) bool {
		return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r)), want) == 1
	})
}

// MarkVerified gives the domain to the tenant at now.
func (d TenantDomain) MarkVerified(now time.Time) TenantDomain {
	d.Status, d.FailedChecks, d.VerifiedAt, d.LastCheckedAt = DomainVerified, 0, &now, &now
	return d
}

// MarkCheckFailed counts a failed check of a verified domain; the last one allowed loses it.
func (d TenantDomain) MarkCheckFailed(now time.Time) TenantDomain {
	d.LastCheckedAt = &now
	if d.Status == DomainVerified {
		d.FailedChecks++
		if d.FailedChecks >= MaxDomainFailedChecks {
			d.Status = DomainLost
		}
	}
	return d
}

// NewDomainToken makes the 128 random bits of a challenge.
func NewDomainToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NormalizeDomain answers the domain in lower case and, for an international one, in punycode.
func NormalizeDomain(raw string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil || len(ascii) > 253 || !domainNamePattern.MatchString(ascii) {
		return "", errs.New(errs.ValidationFailed, "the request has invalid fields").
			WithFields(errs.FieldError{Field: "domain", Code: errs.InvalidField.Code, Message: "must be a domain name, as example.com"})
	}
	return ascii, nil
}

// DomainRules refuse the domains no tenant may own: public email domains and public suffixes.
type DomainRules struct { //nolint:revive // of the internet domain a tenant proves it owns
	PublicEmailDomains []string
}

// CheckClaimable refuses a normalized domain that is a public email domain or a public suffix, such as com.br.
func (r DomainRules) CheckClaimable(domain string) error {
	if slices.Contains(r.PublicEmailDomains, domain) {
		return errs.Newf(ErrDomainRefused, "%s is a public email domain", domain)
	}
	if suffix, _ := publicsuffix.PublicSuffix(domain); suffix == domain {
		return errs.Newf(ErrDomainRefused, "%s is a public suffix", domain)
	}
	return nil
}
