// Copyright 2026 The Kumi Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kumi-blocks/kagi/proxy"
)

func TestKumiSmsGoesOnlyThroughTheHttpGateway(t *testing.T) {
	bodies := make(chan string, 1)
	gateway := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- r.Header.Get("Content-Type") + " " + string(body)
	}))
	defer gateway.Close()
	defaultClient := proxy.DefaultHttpClient
	proxy.DefaultHttpClient = gateway.Client()
	defer func() { proxy.DefaultHttpClient = defaultClient }()

	provider := &Provider{
		Owner: "admin", Name: "gateway", Category: "SMS", Type: SmsTypeCustomHttp, Endpoint: gateway.URL, Method: http.MethodPost,
		IssuerUrl: "application/json", TemplateCode: "Your code is %s", BodyTemplate: `{"to":"{phoneNumber}","text":"{content}"}`,
	}
	if err := SendSms(provider, "123456", "+5511999990000"); err != nil {
		t.Fatal(err)
	}
	if got, want := <-bodies, `application/json {"to":"+5511999990000","text":"Your code is 123456"}`; got != want {
		t.Fatalf("the gateway received %q, want %q", got, want)
	}

	for _, providerType := range []string{"Twilio SMS", "Aliyun SMS", "Alibaba Cloud PNVS SMS", "Twilio Verify", "Plugin", ""} {
		provider.Type = providerType
		err := SendSms(provider, "123456", "+5511999990000")
		if err == nil || !strings.Contains(err.Error(), "is not supported") {
			t.Errorf("%q: error = %v", providerType, err)
		}
	}
	select {
	case body := <-bodies:
		t.Fatalf("a provider of another type reached the gateway: %s", body)
	default:
	}
}
