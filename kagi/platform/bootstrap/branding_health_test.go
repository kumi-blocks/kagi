package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestBrandingHealthWarnsOnceWhenTheBucketStopsAnsweringAndTellsWhenItIsBack(t *testing.T) {
	var logs bytes.Buffer
	var failure error
	h := newBrandingHealth(func(context.Context) error { return failure }, time.Minute, slog.New(slog.NewTextHandler(&logs, nil)))

	h.probe(context.Background())
	if !h.isUp() || logs.Len() != 0 {
		t.Fatalf("a bucket that answers: up %v, logs %q", h.isUp(), logs.String())
	}
	failure = errors.New("connection refused")
	h.probe(context.Background())
	h.probe(context.Background())
	if h.isUp() || strings.Count(logs.String(), "branding bucket degraded") != 1 || !strings.Contains(logs.String(), "connection refused") {
		t.Fatalf("a bucket down: up %v, logs %q", h.isUp(), logs.String())
	}
	failure = nil
	h.probe(context.Background())
	if !h.isUp() || !strings.Contains(logs.String(), "branding bucket answers again") {
		t.Fatalf("the bucket back: up %v, logs %q", h.isUp(), logs.String())
	}
}

func TestBrandingHealthStopsWithItsContext(t *testing.T) {
	probes := make(chan struct{}, 10)
	h := newBrandingHealth(func(context.Context) error { probes <- struct{}{}; return nil }, time.Millisecond, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- h.Run(ctx) }()
	<-probes
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
