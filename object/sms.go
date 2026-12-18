// Copyright 2021 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

import "fmt"

// SmsTypeCustomHttp is the one kind of SMS provider Kagi sends through: an HTTP gateway the tenant configures.
const SmsTypeCustomHttp = "Custom HTTP SMS"

func getSmsClient(provider *Provider) (*HttpSmsClient, error) {
	if provider.Type != SmsTypeCustomHttp {
		return nil, fmt.Errorf("the SMS provider type: %s is not supported", provider.Type)
	}
	return newHttpSmsClient(provider.Endpoint, provider.Method, provider.Title, provider.TemplateCode, provider.BodyTemplate, provider.HttpHeaders, provider.UserMapping, provider.IssuerUrl, provider.EnableProxy, getTenantHttpClient(provider))
}

func SendSms(provider *Provider, content string, phoneNumbers ...string) error {
	client, err := getSmsClient(provider)
	if err != nil {
		return err
	}
	return client.SendMessage(map[string]string{"code": content}, phoneNumbers...)
}
