package httpapi_test

import (
	"bytes"
	"image"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kumi-blocks/libs/kumi-storage/go/storage/storagetest"

	"github.com/kumi-blocks/kagi/kagi/identity/identitytest"
)

func buildLogo(t *testing.T, width, height int) image.Image {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, width, height))
	for i := range img.Pix {
		img.Pix[i] = uint8(i)
	}
	return img
}

// send is call with a raw body and its Content-Type, answering the raw response.
func (s *server) send(method, path, contentType string, body []byte, token string) *httptest.ResponseRecorder {
	s.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.RemoteAddr = "10.1.2.3:5555"
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

func TestBrandingLogoAPI(t *testing.T) {
	s := newServer(t)
	writer := s.signMFA(identitytest.TenantID, adminSubject, "kagi:branding:write")
	anyone := s.sign(identitytest.TenantID, "reader")

	if got := s.call("GET", "/v1/branding", "", anyone).expect(t, 200, ""); got.body["logo_upload"] != true || got.body["logo"] != nil {
		t.Fatalf("branding before = %v", got.body)
	}
	s.call("GET", "/v1/branding/logo/light", "", anyone).expect(t, 404, "KUMI-0005")

	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, buildLogo(t, 120, 60), nil); err != nil {
		t.Fatal(err)
	}
	rec := s.send("PUT", "/v1/branding/logo/light", "image/png", jpg.Bytes(), writer)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	read := s.call("GET", "/v1/branding", "", anyone).expect(t, 200, "")
	logo, ok := read.body["logo"].(map[string]any)
	if !ok || logo["content_type"] != "image/png" || logo["width"] != float64(120) || logo["height"] != float64(60) || read.body["logo_dark"] != nil {
		t.Fatalf("branding after = %v", read.body)
	}
	version := logo["version"].(string)

	for query, cache := range map[string]string{"?v=" + version: "private, max-age=31536000, immutable", "": "private, no-cache", "?v=old": "private, no-cache"} {
		got := s.send("GET", "/v1/branding/logo/light"+query, "", nil, anyone)
		h := got.Header()
		if got.Code != 200 || h.Get("Content-Type") != "image/png" || h.Get("X-Content-Type-Options") != "nosniff" ||
			h.Get("Content-Disposition") != "inline" || h.Get("Content-Security-Policy") != "default-src 'none'" ||
			h.Get("ETag") != `"`+version+`"` || h.Get("Cache-Control") != cache {
			t.Fatalf("GET %s = %d %v", query, got.Code, h)
		}
		if decoded, err := png.Decode(got.Body); err != nil || decoded.Bounds().Dx() != 120 {
			t.Fatalf("the logo read is not the stored PNG: %v", err)
		}
	}

	svg := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	if rec = s.send("PUT", "/v1/branding/logo/dark", "image/svg+xml", svg, writer); rec.Code != 415 || !bytes.Contains(rec.Body.Bytes(), []byte("KAGI-0028")) {
		t.Fatalf("svg = %d %s", rec.Code, rec.Body)
	}
	var small bytes.Buffer
	if err := png.Encode(&small, buildLogo(t, 16, 16)); err != nil {
		t.Fatal(err)
	}
	if rec = s.send("PUT", "/v1/branding/logo/dark", "image/png", small.Bytes(), writer); rec.Code != 400 || !bytes.Contains(rec.Body.Bytes(), []byte("KAGI-0030")) {
		t.Fatalf("16x16 = %d %s", rec.Code, rec.Body)
	}
	if rec = s.send("PUT", "/v1/branding/logo/dark", "image/png", make([]byte, 600<<10), writer); rec.Code != 413 || !bytes.Contains(rec.Body.Bytes(), []byte("KAGI-0029")) {
		t.Fatalf("600 KiB = %d %s", rec.Code, rec.Body)
	}
	if rec = s.send("PUT", "/v1/branding/logo/sepia", "image/png", jpg.Bytes(), writer); rec.Code != 400 {
		t.Fatalf("unknown variant = %d %s", rec.Code, rec.Body)
	}
	if rec = s.send("PUT", "/v1/branding/logo/dark", "image/png", jpg.Bytes(), s.sign(identitytest.TenantID, adminSubject, "kagi:branding:write")); rec.Code != 403 {
		t.Fatalf("without the second factor = %d %s", rec.Code, rec.Body)
	}
	if rec = s.send("PUT", "/v1/branding/logo/dark", "image/png", jpg.Bytes(), s.signMFA(identitytest.TenantID, adminSubject, "kagi:branding:read")); rec.Code != 403 {
		t.Fatalf("without the scope = %d %s", rec.Code, rec.Body)
	}
	s.call("GET", "/v1/branding/logo/light", "", s.sign(identitytest.PlatformID, operatorSubject)).expect(t, 404, "KUMI-0005")

	s.call("DELETE", "/v1/branding/logo/light", "", writer).expect(t, 204, "")
	s.call("DELETE", "/v1/branding/logo/light", "", writer).expect(t, 404, "KUMI-0005")
	s.call("GET", "/v1/branding/logo/light", "", anyone).expect(t, 404, "KUMI-0005")
	if s.logos.CountObjects(storagetest.BucketName) != 0 {
		t.Fatalf("objects left = %d", s.logos.CountObjects(storagetest.BucketName))
	}
}

func TestBrandingLogoAPIWithoutABucket(t *testing.T) {
	s := newServerWithoutLogos(t)
	writer := s.signMFA(identitytest.TenantID, adminSubject, "kagi:branding:write")
	var raw bytes.Buffer
	if err := png.Encode(&raw, buildLogo(t, 64, 64)); err != nil {
		t.Fatal(err)
	}
	if rec := s.send("PUT", "/v1/branding/logo/light", "image/png", raw.Bytes(), writer); rec.Code != 409 || !bytes.Contains(rec.Body.Bytes(), []byte("KAGI-0027")) {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	if got := s.call("GET", "/v1/branding", "", writer).expect(t, 200, ""); got.body["logo_upload"] != false {
		t.Fatalf("branding = %v", got.body)
	}
	s.call("GET", "/v1/branding/logo/light", "", writer).expect(t, 404, "KUMI-0005")
}
