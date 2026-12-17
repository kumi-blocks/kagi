package domain

import (
	"github.com/kumi-blocks/kagi/kagi/api/gen/go/errcodes"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
)

var (
	ErrScopeNotInCatalog       = define(errcodes.ScopeNotInCatalog)
	ErrPasswordPolicyViolation = define(errcodes.PasswordPolicyViolation)
	ErrSelfMfaReset            = define(errcodes.SelfMfaReset)
)

func define(d errcodes.Definition) errs.Definition {
	return errs.Define(d.Code, d.Name, d.Status, d.GRPCCode, d.Title)
}
