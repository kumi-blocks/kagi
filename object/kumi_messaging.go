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

import (
	"github.com/kumi-blocks/kagi/kumi"
	"github.com/kumi-blocks/kagi/util"
)

// isKumiTenantMessagingProvider makes a tenant's email or SMS provider, which Kagi keeps under the admin owner,
// reach only the Internet when sending, unless the installation allows private hosts (ADR 14 §1).
func isKumiTenantMessagingProvider(provider *Provider) bool {
	return kumi.IsMessagingProviderName(provider.Name) && !kumi.AllowsPrivateMessagingHosts()
}

// CheckKumiMessagingHost refuses, when the installation does not allow private hosts, a host or URL that resolves
// to the intranet.
func CheckKumiMessagingHost(host string) error {
	if kumi.AllowsPrivateMessagingHosts() {
		return nil
	}
	return util.CheckInternetHost(host)
}
