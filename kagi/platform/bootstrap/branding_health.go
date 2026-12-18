package bootstrap

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

const (
	brandingProbeTimeout = 5 * time.Second
	brandingInstruments  = "github.com/kumi-blocks/kagi/kagi/platform/bootstrap"
)

// brandingHealth reads the branding bucket again and again and reports it degraded, with a warning when it stops
// answering and the kagi.branding_bucket.up gauge, but never fails /readyz: a storage outage stops the logos, never
// the sign-in (ADR 33, decision 4).
type brandingHealth struct {
	check  func(context.Context) error
	every  time.Duration
	logger *slog.Logger
	up     atomic.Bool
}

func newBrandingHealth(check func(context.Context) error, every time.Duration, logger *slog.Logger) *brandingHealth {
	h := &brandingHealth{check: check, every: every, logger: logger}
	h.up.Store(true)
	return h
}

func (h *brandingHealth) Name() string { return "branding-bucket" }

func (h *brandingHealth) Run(ctx context.Context) error {
	registration, err := h.registerGauge()
	if err != nil {
		return err
	}
	defer func() { _ = registration.Unregister() }()
	ticker := time.NewTicker(h.every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			h.probe(ctx)
		}
	}
}

func (h *brandingHealth) probe(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, brandingProbeTimeout)
	defer cancel()
	err := h.check(ctx)
	was := h.up.Swap(err == nil)
	switch {
	case was && err != nil:
		h.logger.WarnContext(ctx, "branding bucket degraded: logo uploads and reads fail, the sign-in goes on",
			"variable", "KAGI_BRANDING_BUCKET", "error", err)
	case !was && err == nil:
		h.logger.InfoContext(ctx, "branding bucket answers again", "variable", "KAGI_BRANDING_BUCKET")
	}
}

func (h *brandingHealth) isUp() bool { return h.up.Load() }

func (h *brandingHealth) registerGauge() (metric.Registration, error) {
	meter := otel.Meter(brandingInstruments)
	gauge, err := meter.Int64ObservableGauge("kagi.branding_bucket.up",
		metric.WithDescription("1 while the branding bucket answers, 0 while it is degraded"))
	if err != nil {
		return nil, err
	}
	return meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		value := int64(0)
		if h.isUp() {
			value = 1
		}
		o.ObserveInt64(gauge, value)
		return nil
	}, gauge)
}
