//go:build integration

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	"github.com/kumi-blocks/libs/kumi-storage/go/s3"
	"github.com/kumi-blocks/libs/kumi-storage/go/storage"
	"github.com/kumi-blocks/libs/kumi-testkit/go/miniotest"

	"github.com/kumi-blocks/kagi/kagi/identity/domain"
)

const brandingBucket = "kagi-branding"

type brandingLogo struct {
	Version     string `json:"version"`
	ContentType string `json:"content_type"`
	Width       int    `json:"width"`
	Height      int    `json:"height"`
}

type brandingAnswer struct {
	DisplayName string        `json:"display_name"`
	Logo        *brandingLogo `json:"logo"`
	LogoDark    *brandingLogo `json:"logo_dark"`
	LogoUpload  bool          `json:"logo_upload"`
}

// TestTheBrandingLogoOnMinIO runs ADR 33 decision 4 on the fork's binary with MinIO behind kumi-storage: the logo goes
// to KAGI_BRANDING_BUCKET under the tenant's prefix as a PNG of its own sha256, the console app's columns point at
// it, a new one removes the old file, the rest of the brand and a restart keep it, the delete takes it away, and the
// purge of the closed tenant takes the rest.
func TestTheBrandingLogoOnMinIO(t *testing.T) {
	ctx := context.Background()
	minio, err := miniotest.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(minio.Terminate)
	if err = minio.CreateBucket(ctx, brandingBucket, false); err != nil {
		t.Fatal(err)
	}
	minio.Configure(t)
	f := startForkWith(t, ctx, forkOptions{env: []string{
		"KAGI_BRANDING_BUCKET=" + brandingBucket, "KAGI_TENANT_PURGE_AFTER=2s", "KAGI_TENANT_PURGE_EVERY=1s",
	}})
	bucket := openBrandingBucket(t, ctx)

	platformToken := waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:tenants:write")
	tenant := ids.NewV7()
	provisionTenant(t, f, platformToken, tenant)
	var adminApp struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	callAPI(t, f.api, platformToken, http.MethodPost, "/v1/tenants/"+tenant.String()+"/admin-apps", `{"name":"brand admin"}`, http.StatusCreated, &adminApp)
	token := issueToken(t, f.idp, adminApp.ClientID, adminApp.ClientSecret, "kagi:branding:read kagi:branding:write")

	var before brandingAnswer
	callAPI(t, f.api, token, http.MethodGet, "/v1/branding", "", http.StatusOK, &before)
	if !before.LogoUpload || before.Logo != nil {
		t.Fatalf("branding before = %+v", before)
	}

	light := uploadLogo(t, f, token, "light", "image/png", encodeLogo(t, "png", 200, 80))
	dark := uploadLogo(t, f, token, "dark", "image/jpeg", encodeLogo(t, "jpeg", 64, 64))
	if light.Logo == nil || light.Logo.Width != 200 || light.Logo.Height != 80 || dark.LogoDark == nil || dark.LogoDark.Width != 64 {
		t.Fatalf("uploads = %+v / %+v", light, dark)
	}
	checkAuditFact(t, f, tenant, domain.ActionBrandingUpdated, cloudevent.Actor{ID: adminApp.ClientID, Type: cloudevent.ActorApp})
	checkLogoObjects(t, ctx, bucket, tenant, "logo/dark-"+dark.LogoDark.Version+".png", "logo/light-"+light.Logo.Version+".png")
	readLogo(t, f, token, "light", light.Logo.Version, 200)

	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><script>alert(1)</script></svg>`)
	if status, body := putLogo(t, f, token, "light", "image/png", svg); status != http.StatusUnsupportedMediaType || !strings.Contains(body, "KAGI-0028") {
		t.Fatalf("svg = %d %s", status, body)
	}

	replaced := uploadLogo(t, f, token, "light", "image/png", encodeLogo(t, "png", 100, 100))
	if replaced.Logo.Version == light.Logo.Version {
		t.Fatal("a new file kept the old version")
	}
	checkLogoObjects(t, ctx, bucket, tenant, "logo/dark-"+dark.LogoDark.Version+".png", "logo/light-"+replaced.Logo.Version+".png")

	var renamed brandingAnswer
	callAPI(t, f.api, token, http.MethodPut, "/v1/branding", `{"display_name":"Acme"}`, http.StatusOK, &renamed)
	if renamed.DisplayName != "Acme" || renamed.Logo == nil || renamed.Logo.Version != replaced.Logo.Version || renamed.LogoDark == nil {
		t.Fatalf("the rest of the brand dropped a logo: %+v", renamed)
	}

	f.restart(t)
	platformToken = waitForToken(t, f.idp, f.platform.String()+".admin", platformSecret, "kagi:tenants:write")
	readLogo(t, f, token, "light", replaced.Logo.Version, 100)

	callAPI(t, f.api, token, http.MethodDelete, "/v1/branding/logo/dark", "", http.StatusNoContent, nil)
	var after brandingAnswer
	callAPI(t, f.api, token, http.MethodGet, "/v1/branding", "", http.StatusOK, &after)
	if after.LogoDark != nil || after.Logo == nil || after.DisplayName != "Acme" {
		t.Fatalf("branding after the delete = %+v", after)
	}
	callAPI(t, f.api, token, http.MethodGet, "/v1/branding/logo/dark", "", http.StatusNotFound, nil)
	checkLogoObjects(t, ctx, bucket, tenant, "logo/light-"+replaced.Logo.Version+".png")

	applyTenantState(t, f, platformToken, tenant, "closed", 3, http.StatusOK)
	waitForPurgedLogos(t, ctx, bucket, tenant)
}

// waitForPurgedLogos waits for the purge of the closed tenant to take its logo files out of the bucket.
func waitForPurgedLogos(t *testing.T, ctx context.Context, bucket storage.Bucket, tenant ids.UUID) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		page, err := bucket.List(ctx, tenant.String()+"/", "", 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Objects) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the closed tenant still has %d files", len(page.Objects))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// checkLogoUploadOff is the fork without KAGI_BRANDING_BUCKET: the brand says so and the upload answers 409.
func checkLogoUploadOff(t *testing.T, f startedFork, token string) {
	t.Helper()
	var branding brandingAnswer
	callAPI(t, f.api, token, http.MethodGet, "/v1/branding", "", http.StatusOK, &branding)
	if branding.LogoUpload {
		t.Fatalf("branding = %+v", branding)
	}
	if status, body := putLogo(t, f, token, "light", "image/png", encodeLogo(t, "png", 64, 64)); status != http.StatusConflict || !strings.Contains(body, "KAGI-0027") {
		t.Fatalf("upload without a bucket = %d %s", status, body)
	}
}

func encodeLogo(t *testing.T, format string, width, height int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			img.Set(x, y, color.NRGBA{R: uint8(x * 3), G: uint8(y * 5), B: 120, A: 255})
		}
	}
	var buf bytes.Buffer
	var err error
	if format == "jpeg" {
		err = jpeg.Encode(&buf, img, nil)
	} else {
		err = png.Encode(&buf, img)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func putLogo(t *testing.T, f startedFork, token, variant, contentType string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, f.api+"/v1/branding/logo/"+variant, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func uploadLogo(t *testing.T, f startedFork, token, variant, contentType string, body []byte) brandingAnswer {
	t.Helper()
	status, raw := putLogo(t, f, token, variant, contentType, body)
	if status != http.StatusOK {
		t.Fatalf("PUT logo %s = %d %s", variant, status, raw)
	}
	var out brandingAnswer
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func readLogo(t *testing.T, f startedFork, token, variant, version string, width int) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, f.api+"/v1/branding/logo/"+variant+"?v="+version, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "image/png" ||
		resp.Header.Get("Cache-Control") != "private, max-age=31536000, immutable" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("GET logo %s = %d %v", variant, resp.StatusCode, resp.Header)
	}
	img, err := png.Decode(resp.Body)
	if err != nil || img.Bounds().Dx() != width {
		t.Fatalf("the logo read is not the PNG stored: %v", err)
	}
}

// openBrandingBucket reads the bucket the way an operator would, through the STORAGE_* miniotest set.
func openBrandingBucket(t *testing.T, ctx context.Context) storage.Bucket {
	t.Helper()
	cfg, err := storage.ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	client, err := storage.Open(ctx, cfg, s3.Factory{})
	if err != nil {
		t.Fatal(err)
	}
	bucket, err := client.OpenBucket(ctx, brandingBucket)
	if err != nil {
		t.Fatal(err)
	}
	return bucket
}

// checkLogoObjects proves the bucket holds exactly the tenant's current files, with the class and tenant metadata.
func checkLogoObjects(t *testing.T, ctx context.Context, bucket storage.Bucket, tenant ids.UUID, want ...string) {
	t.Helper()
	page, err := bucket.List(ctx, tenant.String()+"/", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, o := range page.Objects {
		keys = append(keys, strings.TrimPrefix(o.Key, tenant.String()+"/"))
	}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("objects = %v, want %v", keys, want)
	}
	info, err := bucket.Stat(ctx, tenant.String()+"/"+want[0])
	if err != nil {
		t.Fatal(err)
	}
	if info.ContentType != "image/png" || info.Metadata[storage.MetadataTenant] != tenant.String() || info.Metadata[storage.MetadataClass] != "kagi-branding" {
		t.Fatalf("object = %+v", info)
	}
}
