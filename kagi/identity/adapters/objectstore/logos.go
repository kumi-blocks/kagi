// Package objectstore keeps Kagi's brand files on kumi-storage (ADR 33): one bucket, KAGI_BRANDING_BUCKET, with each
// tenant's files under its own prefix, which the library imposes.
package objectstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-storage/go/azblob"
	"github.com/kumi-blocks/libs/kumi-storage/go/gcs"
	"github.com/kumi-blocks/libs/kumi-storage/go/s3"
	"github.com/kumi-blocks/libs/kumi-storage/go/storage"
	"github.com/kumi-blocks/libs/kumi-storage/go/storage/localfs"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const (
	BrandingClass = "kagi-branding"
	logoPurgePage = 100
)

// OpenClient opens the provider of STORAGE_* with every backend the binary carries.
func OpenClient(ctx context.Context, lookup func(string) (string, bool)) (*storage.Client, error) {
	cfg, err := storage.ConfigFromLookup(lookup)
	if err != nil {
		return nil, err
	}
	return storage.Open(ctx, cfg, s3.Factory{}, azblob.Factory{}, gcs.Factory{}, localfs.Factory{})
}

type LogoStore struct {
	bucket storage.Bucket
}

var _ domain.LogoStore = (*LogoStore)(nil)

func NewLogoStore(b storage.Bucket) (*LogoStore, error) {
	classed, err := storage.MarkClass(b, BrandingClass)
	if err != nil {
		return nil, err
	}
	return &LogoStore{bucket: classed}, nil
}

// CheckBucket refuses a branding bucket that is missing or, unless STORAGE_REQUIRE_ENCRYPTION is false, has no
// encryption at rest. The brand needs no object lock.
func (s *LogoStore) CheckBucket(ctx context.Context) error {
	if err := s.bucket.CheckBucket(ctx, storage.BucketRequirements{Encryption: true}); err != nil {
		return fmt.Errorf("objectstore: branding bucket: %w", err)
	}
	return nil
}

func (s *LogoStore) PutLogo(ctx context.Context, tenantID ids.UUID, logo domain.SanitizedLogo) error {
	scoped, err := s.scope(tenantID)
	if err != nil {
		return err
	}
	_, err = scoped.Put(ctx, logo.Key, bytes.NewReader(logo.PNG), storage.PutOptions{
		ContentType: domain.LogoContentType, Size: int64(len(logo.PNG)), SHA256: logo.Version, IfAbsent: true,
	})
	if errors.Is(err, storage.ErrExists) {
		return nil
	}
	return toDomainError("put", logo.Key, err)
}

func (s *LogoStore) OpenLogo(ctx context.Context, tenantID ids.UUID, key string) (io.ReadCloser, error) {
	scoped, err := s.scope(tenantID)
	if err != nil {
		return nil, err
	}
	body, _, err := scoped.Open(ctx, key, storage.OpenOptions{})
	if err != nil {
		return nil, toDomainError("open", key, err)
	}
	return body, nil
}

func (s *LogoStore) DeleteLogo(ctx context.Context, tenantID ids.UUID, key string) error {
	scoped, err := s.scope(tenantID)
	if err != nil {
		return err
	}
	return toDomainError("delete", key, scoped.Delete(ctx, key))
}

func (s *LogoStore) DeleteTenantLogos(ctx context.Context, tenantID ids.UUID) (int, error) {
	scoped, err := s.scope(tenantID)
	if err != nil {
		return 0, err
	}
	deleted := 0
	for {
		listed, err := scoped.List(ctx, domain.LogoPrefix, "", logoPurgePage)
		if err != nil {
			return deleted, toDomainError("list", domain.LogoPrefix, err)
		}
		for _, object := range listed.Objects {
			if err = scoped.Delete(ctx, object.Key); err != nil && !errors.Is(err, storage.ErrNotFound) {
				return deleted, toDomainError("delete", object.Key, err)
			}
			deleted++
		}
		if len(listed.Objects) < logoPurgePage {
			return deleted, nil
		}
	}
}

func (s *LogoStore) scope(tenantID ids.UUID) (storage.Bucket, error) {
	return storage.ScopeToTenant(s.bucket, tenantID.String())
}

// toDomainError answers 503 when the storage is down and 404 when the file is gone, so the API does not hide them
// as internal errors.
func toDomainError(op, key string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, storage.ErrNotFound):
		return errs.Newf(errs.NotFound, "the logo file %s is not in the branding bucket", key)
	case errors.Is(err, storage.ErrUnavailable):
		return errs.Wrap(errs.Unavailable, err, "the branding bucket does not answer")
	default:
		return fmt.Errorf("objectstore: %s %s: %w", op, key, err)
	}
}
