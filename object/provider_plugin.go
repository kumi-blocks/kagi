// Copyright 2026 The Casdoor Authors. All Rights Reserved.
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

import (
	"github.com/kumi-blocks/kagi/edition"
)

// Third-party sign-in and ID verification by actions of kind "idp" and "idv" installed from the Marketplace, such as
// the government and office IM platforms (Zhejiang Zhengding, WeLink, Yunzhijia) and the real-name checks of Tencent
// Cloud. They need an enterprise edition license.

// CheckProviderEdition refuses saving a provider of a kind that needs a license the instance doesn't have
func CheckProviderEdition(provider *Provider) error {
	if provider == nil || provider.Type != ProviderTypePlugin {
		return nil
	}
	if provider.Category == "OAuth" {
		return edition.Require(edition.Enterprise, edition.FeaturePluginIdp)
	}
	if provider.Category == "ID Verification" {
		return edition.Require(edition.Enterprise, edition.FeaturePluginIdv)
	}
	return nil
}
