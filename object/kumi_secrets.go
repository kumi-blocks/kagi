// Copyright 2026 The Kumi Authors. All Rights Reserved.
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

import "github.com/kumi-blocks/kagi/kumi"

// The xorm processors keep these secrets encrypted by the Kumi key port in the database and in plaintext everywhere
// else. A failed encryption panics before the row is written, so plaintext never reaches the database.

func (application *Application) transformKumiSecrets(transform func(purpose string, tenantId string, value string) string) {
	tenant := chooseKumiTenant(application.Organization, application.Owner)
	application.ClientSecret = transform(kumi.PurposeAppSecret, tenant, application.ClientSecret)
	application.PreviousClientSecret = transform(kumi.PurposeAppSecret, tenant, application.PreviousClientSecret)
	application.ExpireInHours = kumi.CapAccessTokenHours(application.ExpireInHours)
}

func (application *Application) BeforeInsert() {
	application.transformKumiSecrets(sealKumiValue)
}

func (application *Application) AfterInsert() {
	application.transformKumiSecrets(openKumiValue)
}

func (application *Application) BeforeUpdate() {
	application.transformKumiSecrets(sealKumiValue)
}

func (application *Application) AfterUpdate() {
	application.transformKumiSecrets(openKumiValue)
}

func (application *Application) AfterLoad() {
	application.transformKumiSecrets(openKumiValue)
}

func (provider *Provider) transformKumiSecrets(transform func(purpose string, tenantId string, value string) string) {
	tenant := chooseKumiTenant(provider.Owner)
	provider.ClientSecret = transform(kumi.PurposeIdpSecret, tenant, provider.ClientSecret)
	provider.ClientSecret2 = transform(kumi.PurposeIdpSecret, tenant, provider.ClientSecret2)
	if kumi.IsMessagingProviderName(provider.Name) {
		for name, value := range provider.HttpHeaders {
			provider.HttpHeaders[name] = transform(kumi.PurposeIdpSecret, tenant, value)
		}
	}
}

func (provider *Provider) BeforeInsert() {
	provider.transformKumiSecrets(sealKumiValue)
}

func (provider *Provider) AfterInsert() {
	provider.transformKumiSecrets(openKumiValue)
}

func (provider *Provider) BeforeUpdate() {
	provider.transformKumiSecrets(sealKumiValue)
}

func (provider *Provider) AfterUpdate() {
	provider.transformKumiSecrets(openKumiValue)
}

func (provider *Provider) AfterLoad() {
	provider.transformKumiSecrets(openKumiValue)
}

func (token *Token) transformKumiSecrets(transform func(purpose string, tenantId string, value string) string) {
	tenant := chooseKumiTenant(token.Organization, token.Owner)
	token.AccessToken = transform(kumi.PurposeToken, tenant, token.AccessToken)
	token.RefreshToken = transform(kumi.PurposeToken, tenant, token.RefreshToken)
	token.IdToken = transform(kumi.PurposeToken, tenant, token.IdToken)
}

func (token *Token) BeforeInsert() {
	token.transformKumiSecrets(sealKumiValue)
}

func (token *Token) AfterInsert() {
	token.transformKumiSecrets(openKumiValue)
}

func (token *Token) BeforeUpdate() {
	token.transformKumiSecrets(sealKumiValue)
}

func (token *Token) AfterUpdate() {
	token.transformKumiSecrets(openKumiValue)
}

func (token *Token) AfterLoad() {
	token.transformKumiSecrets(openKumiValue)
}
