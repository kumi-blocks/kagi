package command

import (
	"context"
	"crypto/rand"
	"math/big"
	"strings"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const (
	temporaryPasswordLength = 20
	temporaryPasswordTries  = 10
)

// passwordClasses leave out the characters people confuse when they copy a password by hand.
var passwordClasses = []string{"ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789", "!@#$%*-_=+?"}

type temporaryPassword struct {
	password  string
	expiresAt time.Time
}

// issueTemporaryPassword draws a password the tenant's policy accepts, valid for the installation's TTL (ADR 29
// point A). The draw has every class, so only a repeated character or a longer minimum makes the policy refuse it.
func (d Deps) issueTemporaryPassword(ctx context.Context, tenantID ids.UUID, username string) (temporaryPassword, error) {
	policy, err := d.Directory.FindPasswordPolicy(ctx, tenantID)
	if err != nil {
		return temporaryPassword{}, err
	}
	length := min(max(temporaryPasswordLength, d.Settings.MinPasswordLength, policy.MinLength), domain.MaxPasswordLength)
	violation := ""
	for range temporaryPasswordTries {
		password, err := generatePassword(length)
		if err != nil {
			return temporaryPassword{}, err
		}
		violation, err = d.Directory.CheckPassword(ctx, tenantID, username, password)
		if err != nil {
			return temporaryPassword{}, err
		}
		if violation == "" {
			return temporaryPassword{password: password, expiresAt: d.Clock.Now().Add(d.Settings.TemporaryPasswordTTL)}, nil
		}
	}
	return temporaryPassword{}, errs.New(domain.ErrPasswordPolicyViolation, "no temporary password met the tenant's policy: "+violation)
}

// generatePassword draws one character of each class and fills the rest from every class, in random order.
func generatePassword(length int) (string, error) {
	all := strings.Join(passwordClasses, "")
	out := make([]byte, 0, length)
	for i := range length {
		set := all
		if i < len(passwordClasses) {
			set = passwordClasses[i]
		}
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return "", err
		}
		out = append(out, set[n.Int64()])
	}
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}
