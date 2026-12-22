package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

var _ domain.SignInRepository = (*Store)(nil)

const signInFlowColumns = "id_hash, stage, tenant_id, user_id, first_factor, code_challenge, nonce, dpop_jkt, pending_secret, host(client_ip), attempts, " +
	"expires_at, coalesce(provider_name, ''), coalesce(sso_domain, ''), idp_state_hash, coalesce(idp_nonce, ''), idp_verifier, step_up"

func (s *Store) SaveSignInFlow(ctx context.Context, f domain.SignInFlow) error {
	return s.runOperation(ctx, "save_sign_in_flow", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			`INSERT INTO sign_in_flows (id_hash, stage, tenant_id, user_id, first_factor, code_challenge, nonce, dpop_jkt, pending_secret, client_ip, attempts,
			 expires_at, provider_name, sso_domain, idp_state_hash, idp_nonce, idp_verifier, step_up)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::inet, $11, $12, NULLIF($13, ''), NULLIF($14, ''), $15, NULLIF($16, ''), $17, $18)
			 ON CONFLICT (id_hash) DO UPDATE SET stage = EXCLUDED.stage, user_id = EXCLUDED.user_id, pending_secret = EXCLUDED.pending_secret`,
			f.IDHash, string(f.Stage), nullID(f.TenantID), nullID(f.UserID), f.FirstFactor, f.CodeChallenge, f.Nonce, f.DPoPJkt, f.PendingSecret,
			f.ClientIP, f.Attempts, f.ExpiresAt, f.ProviderName, f.SSODomain, f.IdPStateHash, f.IdPNonce, f.IdPVerifier, f.StepUp)
		return err
	})
}

func (s *Store) FindSignInFlow(ctx context.Context, idHash []byte, now time.Time) (domain.SignInFlow, error) {
	return s.readSignInFlow(ctx, "find_sign_in_flow",
		"SELECT "+signInFlowColumns+" FROM sign_in_flows WHERE id_hash = $1 AND expires_at > $2", idHash, now)
}

func (s *Store) ConsumeSignInFlow(ctx context.Context, idHash []byte, now time.Time) (domain.SignInFlow, error) {
	return s.readSignInFlow(ctx, "consume_sign_in_flow",
		"DELETE FROM sign_in_flows WHERE id_hash = $1 AND expires_at > $2 RETURNING "+signInFlowColumns, idHash, now)
}

func (s *Store) ConsumeSignInState(ctx context.Context, idHash, stateHash []byte, now time.Time) (domain.SignInFlow, error) {
	return s.readSignInFlow(ctx, "consume_sign_in_state",
		`UPDATE sign_in_flows SET idp_state_hash = NULL WHERE id_hash = $1 AND expires_at > $2 AND stage = 'sso' AND idp_state_hash = $3
		 RETURNING `+signInFlowColumns, idHash, now, stateHash)
}

func (s *Store) IncrementSignInFlowAttempts(ctx context.Context, idHash []byte) (int, error) {
	attempts := 0
	err := s.runOperation(ctx, "increment_sign_in_flow_attempts", func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "UPDATE sign_in_flows SET attempts = attempts + 1 WHERE id_hash = $1 RETURNING attempts", idHash).Scan(&attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.New(errs.NotFound, "sign-in flow not found")
		}
		return err
	})
	return attempts, err
}

func (s *Store) DeleteSignInFlow(ctx context.Context, idHash []byte) error {
	return s.runOperation(ctx, "delete_sign_in_flow", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM sign_in_flows WHERE id_hash = $1", idHash)
		return err
	})
}

func (s *Store) RecordSignInAttempt(ctx context.Context, a domain.SignInAttempt) error {
	return s.runOperation(ctx, "record_sign_in_attempt", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO sign_in_attempts (key_kind, key_hash, failed, attempted_at) VALUES ($1, $2, $3, $4)",
			string(a.Kind), a.KeyHash, a.Failed, a.AttemptedAt)
		return err
	})
}

func (s *Store) CountSignInAttempts(ctx context.Context, kind domain.SignInKeyKind, keyHash []byte, since time.Time, onlyFailed bool) (int, error) {
	count := 0
	err := s.runOperation(ctx, "count_sign_in_attempts", func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			"SELECT count(*) FROM sign_in_attempts WHERE key_kind = $1 AND key_hash = $2 AND attempted_at > $3 AND (failed OR NOT $4)",
			string(kind), keyHash, since, onlyFailed).Scan(&count)
	})
	return count, err
}

func (s *Store) ClearSignInFailures(ctx context.Context, kind domain.SignInKeyKind, keyHash []byte) error {
	return s.runOperation(ctx, "clear_sign_in_failures", func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM sign_in_attempts WHERE key_kind = $1 AND key_hash = $2 AND failed", string(kind), keyHash)
		return err
	})
}

func (s *Store) DeleteExpiredSignIns(ctx context.Context, now, attemptsBefore time.Time) (int64, error) {
	var deleted int64
	err := s.runOperation(ctx, "delete_expired_sign_ins", func(ctx context.Context, tx pgx.Tx) error {
		flows, err := tx.Exec(ctx, "DELETE FROM sign_in_flows WHERE expires_at <= $1", now)
		if err != nil {
			return err
		}
		resets, err := tx.Exec(ctx, "DELETE FROM password_resets WHERE expires_at <= $1", now)
		if err != nil {
			return err
		}
		attempts, err := tx.Exec(ctx, "DELETE FROM sign_in_attempts WHERE attempted_at <= $1", attemptsBefore)
		deleted = flows.RowsAffected() + resets.RowsAffected() + attempts.RowsAffected()
		return err
	})
	return deleted, err
}

func (s *Store) readSignInFlow(ctx context.Context, operation, statement string, args ...any) (domain.SignInFlow, error) {
	var f domain.SignInFlow
	err := s.runOperation(ctx, operation, func(ctx context.Context, tx pgx.Tx) error {
		var stage string
		var tenantID, userID *ids.UUID
		err := tx.QueryRow(ctx, statement, args...).Scan(&f.IDHash, &stage, &tenantID, &userID, &f.FirstFactor, &f.CodeChallenge,
			&f.Nonce, &f.DPoPJkt, &f.PendingSecret, &f.ClientIP, &f.Attempts, &f.ExpiresAt, &f.ProviderName, &f.SSODomain, &f.IdPStateHash,
			&f.IdPNonce, &f.IdPVerifier, &f.StepUp)
		if errors.Is(err, pgx.ErrNoRows) {
			return errs.New(errs.NotFound, "sign-in flow not found or expired")
		}
		f.Stage = domain.SignInStage(stage)
		if tenantID != nil {
			f.TenantID = *tenantID
		}
		if userID != nil {
			f.UserID = *userID
		}
		return err
	})
	return f, err
}

func nullID(id ids.UUID) *ids.UUID {
	if id == ids.Nil {
		return nil
	}
	return &id
}
