package command_test

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"testing"

	"github.com/kumi-blocks/libs/kumi-core/go/errs"
	"github.com/kumi-blocks/libs/kumi-storage/go/storage/storagetest"

	"github.com/kumi-blocks/kagi/kagi/identity/adapters/objectstore"
	"github.com/kumi-blocks/kagi/kagi/identity/command"
	"github.com/kumi-blocks/kagi/kagi/identity/domain"
	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func buildLogoPNG(t *testing.T, shade uint8) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 40, 32))
	for i := range img.Pix {
		img.Pix[i] = shade
	}
	img.Set(0, 0, color.NRGBA{A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newLogoEnv(t *testing.T) (identitytest.Env, *storagetest.Fake) {
	t.Helper()
	env := newEnv()
	bucket, fake := storagetest.NewBucket(t, storagetest.BucketOptions{Encryption: true})
	store, err := objectstore.NewLogoStore(bucket)
	if err != nil {
		t.Fatal(err)
	}
	env.Deps.Logos = store
	return env, fake
}

// TestALogoIsReplacedAndRemoved follows ADR 33 decision 4: the upload goes to the bucket under the key of its sha256,
// the brand points at it, the file it replaces goes, and each change is audited with the sha256 before and after.
func TestALogoIsReplacedAndRemoved(t *testing.T) {
	env, fake := newLogoEnv(t)
	replace, remove := command.NewReplaceLogo(env.Deps), command.NewDeleteLogo(env.Deps)
	actor := withMFA(admin)

	first, err := replace.Execute(tenantCtx(), command.ReplaceLogoInput{Actor: actor, Variant: domain.LogoLight, Image: buildLogoPNG(t, 10)})
	if err != nil {
		t.Fatal(err)
	}
	if first.Logo == nil || first.Logo.Width != 40 || first.Logo.Height != 32 || first.LogoDark != nil || fake.CountObjects(storagetest.BucketName) != 1 {
		t.Fatalf("first = %+v, objects = %d", first, fake.CountObjects(storagetest.BucketName))
	}
	checkLogoAudit(t, env, domain.LogoLight, "", first.Logo.Version)

	again, err := replace.Execute(tenantCtx(), command.ReplaceLogoInput{Actor: actor, Variant: domain.LogoLight, Image: buildLogoPNG(t, 10)})
	if err != nil || again.Logo.Key != first.Logo.Key || fake.CountObjects(storagetest.BucketName) != 1 {
		t.Fatalf("the same file again = %+v, %v", again.Logo, err)
	}

	second, err := replace.Execute(tenantCtx(), command.ReplaceLogoInput{Actor: actor, Variant: domain.LogoLight, Image: buildLogoPNG(t, 90)})
	if err != nil || second.Logo.Version == first.Logo.Version || fake.CountObjects(storagetest.BucketName) != 1 {
		t.Fatalf("second = %+v, %v, objects = %d", second.Logo, err, fake.CountObjects(storagetest.BucketName))
	}
	checkLogoAudit(t, env, domain.LogoLight, first.Logo.Version, second.Logo.Version)
	stored, _ := env.Directory.FindBranding(tenantCtx(), identitytest.TenantID)
	if stored.Logo == nil || stored.Logo.Key != second.Logo.Key {
		t.Fatalf("stored = %+v", stored.Logo)
	}
	body, err := env.Deps.Logos.OpenLogo(tenantCtx(), identitytest.TenantID, second.Logo.Key)
	if err != nil {
		t.Fatal(err)
	}
	_ = body.Close()

	if err = remove.Execute(tenantCtx(), command.DeleteLogoInput{Actor: actor, Variant: domain.LogoLight}); err != nil {
		t.Fatal(err)
	}
	checkLogoAudit(t, env, domain.LogoLight, second.Logo.Version, "")
	if stored, _ = env.Directory.FindBranding(tenantCtx(), identitytest.TenantID); stored.Logo != nil || fake.CountObjects(storagetest.BucketName) != 0 {
		t.Fatalf("after delete = %+v, objects = %d", stored.Logo, fake.CountObjects(storagetest.BucketName))
	}
	if err = remove.Execute(tenantCtx(), command.DeleteLogoInput{Actor: actor, Variant: domain.LogoLight}); !errs.HasCode(err, errs.NotFound) {
		t.Fatalf("delete again = %v", err)
	}
}

func checkLogoAudit(t *testing.T, env identitytest.Env, variant domain.LogoVariant, before, after string) {
	t.Helper()
	last := env.Store.Audit[len(env.Store.Audit)-1]
	if last.Action != domain.ActionBrandingUpdated || last.Result != domain.ResultSuccess || last.Details["logo"] != string(variant) ||
		last.Details["sha256_before"] != before || last.Details["sha256_after"] != after {
		t.Fatalf("audit = %+v", last)
	}
}

func TestALogoChangeNeedsTheBucketAndTheSecondFactor(t *testing.T) {
	off := newEnv()
	in := command.ReplaceLogoInput{Actor: withMFA(admin), Variant: domain.LogoDark, Image: buildLogoPNG(t, 10)}
	if _, err := command.NewReplaceLogo(off.Deps).Execute(tenantCtx(), in); !errs.HasCode(err, domain.ErrLogoUploadOff) {
		t.Fatalf("without a bucket = %v", err)
	}
	if err := command.NewDeleteLogo(off.Deps).Execute(tenantCtx(), command.DeleteLogoInput{Actor: admin, Variant: domain.LogoDark}); !errs.HasCode(err, domain.ErrLogoUploadOff) {
		t.Fatalf("delete without a bucket = %v", err)
	}
	if last := off.Store.Audit[len(off.Store.Audit)-1]; last.Result != domain.ResultFailure || last.ErrorCode != string(domain.ErrLogoUploadOff.Code) {
		t.Fatalf("the refusal is audited: %+v", last)
	}

	env, fake := newLogoEnv(t)
	in.Actor = admin
	if _, err := command.NewReplaceLogo(env.Deps).Execute(tenantCtx(), in); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("without the second factor = %v", err)
	}
	in.Actor = domain.Actor{Subject: "tid.erp", ClientID: "tid.erp", Channel: domain.ChannelAPI}
	if _, err := command.NewReplaceLogo(env.Deps).Execute(tenantCtx(), in); err != nil {
		t.Fatalf("an app has no second factor to prove: %v", err)
	}
	in.Image = []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	if _, err := command.NewReplaceLogo(env.Deps).Execute(tenantCtx(), in); !errs.HasCode(err, domain.ErrLogoTypeUnsupported) {
		t.Fatalf("svg = %v", err)
	}
	if fake.CountObjects(storagetest.BucketName) != 1 {
		t.Fatalf("objects = %d", fake.CountObjects(storagetest.BucketName))
	}
}

func TestALogoTheBrandCannotPointAtLeavesNoFile(t *testing.T) {
	env, fake := newLogoEnv(t)
	env.Directory.Fail("SaveLogo", errors.New("directory down"))
	in := command.ReplaceLogoInput{Actor: withMFA(admin), Variant: domain.LogoLight, Image: buildLogoPNG(t, 10)}
	if _, err := command.NewReplaceLogo(env.Deps).Execute(tenantCtx(), in); err == nil {
		t.Fatal("the failure was hidden")
	}
	if fake.CountObjects(storagetest.BucketName) != 0 {
		t.Fatalf("objects = %d", fake.CountObjects(storagetest.BucketName))
	}

	fake.SetUnavailable(true)
	if _, err := command.NewReplaceLogo(env.Deps).Execute(tenantCtx(), in); !errs.HasCode(err, errs.Unavailable) {
		t.Fatalf("storage down = %v", err)
	}
}

func TestTheBrandKeepsItsLogosAndNeedsTheSecondFactor(t *testing.T) {
	env, _ := newLogoEnv(t)
	logo, err := command.NewReplaceLogo(env.Deps).Execute(tenantCtx(), command.ReplaceLogoInput{Actor: withMFA(admin), Variant: domain.LogoDark, Image: buildLogoPNG(t, 10)})
	if err != nil {
		t.Fatal(err)
	}
	update := command.NewUpdateBranding(env.Deps)
	if _, err = update.Execute(tenantCtx(), command.UpdateBrandingInput{Actor: admin, Branding: domain.Branding{DisplayName: "Acme"}}); !errs.HasCode(err, domain.ErrMFARequired) {
		t.Fatalf("without the second factor = %v", err)
	}
	saved, err := update.Execute(tenantCtx(), command.UpdateBrandingInput{Actor: withMFA(admin), Branding: domain.Branding{DisplayName: "Acme"}})
	if err != nil || saved.DisplayName != "Acme" || saved.LogoDark == nil || saved.LogoDark.Key != logo.LogoDark.Key {
		t.Fatalf("saved = %+v, %v", saved, err)
	}
}
