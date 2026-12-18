package objectstore_test

import (
	"bytes"
	"context"
	"image"
	"image/png"
	"io"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-storage/go/storage/storagetest"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/objectstore"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

var (
	tenantA = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x0a}
	tenantB = ids.UUID{0x01, 0x99, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x0b}
)

func newStore(t *testing.T, opts storagetest.BucketOptions) (*objectstore.LogoStore, *storagetest.Fake) {
	t.Helper()
	bucket, fake := storagetest.NewBucket(t, opts)
	store, err := objectstore.NewLogoStore(bucket)
	if err != nil {
		t.Fatal(err)
	}
	return store, fake
}

func TestLogoStoreKeepsEachTenantsFiles(t *testing.T) {
	ctx := context.Background()
	store, fake := newStore(t, storagetest.BucketOptions{Encryption: true})
	if err := store.CheckBucket(ctx); err != nil {
		t.Fatal(err)
	}
	logo, err := domain.SanitizeLogo(domain.LogoLight, buildPNG(t))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = store.PutLogo(ctx, tenantA, logo); err != nil {
			t.Fatalf("put = %v", err)
		}
	}
	body, err := store.OpenLogo(ctx, tenantA, logo.Key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(body)
	_ = body.Close()
	if string(raw) != string(logo.PNG) {
		t.Fatal("the file read is not the file put")
	}
	if _, err = store.OpenLogo(ctx, tenantB, logo.Key); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("another tenant reads it: %v", err)
	}
	if err = store.DeleteLogo(ctx, tenantB, logo.Key); err != nil || fake.CountObjects(storagetest.BucketName) != 1 {
		t.Fatalf("another tenant deletes it: %v", err)
	}
	if err = store.DeleteLogo(ctx, tenantA, logo.Key); err != nil || fake.CountObjects(storagetest.BucketName) != 0 {
		t.Fatalf("delete = %v", err)
	}
	if err = store.DeleteLogo(ctx, tenantA, logo.Key); err != nil {
		t.Fatalf("delete of a file that is gone = %v", err)
	}

	fake.SetUnavailable(true)
	if err = store.PutLogo(ctx, tenantA, logo); !errs.HasCode(err, errs.Unavailable) {
		t.Fatalf("put while down = %v", err)
	}
	if _, err = store.OpenLogo(ctx, tenantA, logo.Key); !errs.HasCode(err, errs.Unavailable) {
		t.Fatalf("open while down = %v", err)
	}
}

func TestLogoStoreRefusesABucketWithoutEncryption(t *testing.T) {
	store, _ := newStore(t, storagetest.BucketOptions{})
	if err := store.CheckBucket(context.Background()); err == nil {
		t.Fatal("a bucket without encryption at rest passed")
	}
}

func buildPNG(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, 40, 40))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestLogoStoreDeletesOnlyTheLogosOfTheTenant(t *testing.T) {
	ctx := context.Background()
	store, fake := newStore(t, storagetest.BucketOptions{Encryption: true})
	for _, variant := range []domain.LogoVariant{domain.LogoLight, domain.LogoDark} {
		logo, err := domain.SanitizeLogo(variant, buildPNG(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, tenant := range []ids.UUID{tenantA, tenantB} {
			if err = store.PutLogo(ctx, tenant, logo); err != nil {
				t.Fatal(err)
			}
		}
	}
	deleted, err := store.DeleteTenantLogos(ctx, tenantA)
	if err != nil || deleted != 2 || fake.CountObjects(storagetest.BucketName) != 2 {
		t.Fatalf("deleted = %d, %v, objects = %d", deleted, err, fake.CountObjects(storagetest.BucketName))
	}
	if deleted, err = store.DeleteTenantLogos(ctx, tenantA); err != nil || deleted != 0 {
		t.Fatalf("again = %d, %v", deleted, err)
	}
	fake.SetUnavailable(true)
	if _, err = store.DeleteTenantLogos(ctx, tenantB); !errs.HasCode(err, errs.Unavailable) {
		t.Fatalf("storage down = %v", err)
	}
}
