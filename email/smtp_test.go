package email

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

func readMessage(t *testing.T, content, text string) *mail.Message {
	t.Helper()
	var raw bytes.Buffer
	if _, err := buildMessage("no-reply@kumi.test", "Kumi", []string{"ana@acme.test"}, "Reset", content, text).WriteTo(&raw); err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(&raw)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestBuildMessageSendsOnlyHTMLWithoutText(t *testing.T) {
	msg := readMessage(t, "<p>hello</p>", "")

	mediaType, _, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mediaType != "text/html" {
		t.Fatalf("content type = %q (%v)", msg.Header.Get("Content-Type"), err)
	}
	if msg.Header.Get("To") != "<ana@acme.test>" && msg.Header.Get("To") != "ana@acme.test" {
		t.Fatalf("to = %q", msg.Header.Get("To"))
	}
}

func TestBuildMessageSendsTheTextWithItsHTMLAlternative(t *testing.T) {
	msg := readMessage(t, "<p>hello</p>", "hello")

	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("content type = %q (%v)", msg.Header.Get("Content-Type"), err)
	}
	reader := multipart.NewReader(msg.Body, params["boundary"])
	var parts []string
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(part)
		parts = append(parts, part.Header.Get("Content-Type")+" "+strings.TrimSpace(string(body)))
	}
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "text/plain") || !strings.HasSuffix(parts[0], "hello") ||
		!strings.HasPrefix(parts[1], "text/html") || !strings.HasSuffix(parts[1], "<p>hello</p>") {
		t.Fatalf("parts = %q", parts)
	}
}
