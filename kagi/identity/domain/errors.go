package domain

import "github.com/kumi-blocks/kagi/kagi/identity/errcodes"

var (
	ErrScopeNotInCatalog       = errcodes.ScopeNotInCatalog
	ErrPasswordPolicyViolation = errcodes.PasswordPolicyViolation
	ErrSelfMfaReset            = errcodes.SelfMfaReset
	ErrRecoveryWithoutProvider = errcodes.RecoveryWithoutProvider
	ErrKeyProviderCannotRotate = errcodes.KeyProviderCannotRotate
	ErrMessagingDelivery       = errcodes.MessagingDeliveryFailed
)
