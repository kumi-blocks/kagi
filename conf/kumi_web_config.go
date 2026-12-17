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

package conf

// applyKumiWebConfig keeps the upstream's CDN and its built-in application out of the config the login pages get:
// the Kumi pages load nothing from another host and never name the built-in organization (ADR 19).
func applyKumiWebConfig(config *WebConfig) {
	config.StaticBaseUrl = ""
	config.DefaultApplication = ""
}
