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

// MarketplaceVersionMeta is what the Marketplace server says about a version right now. The catalog and bundles come
// from the CDN, whose copy may be days old, so before installing, Casdoor checks with the server that the version
// has not been withdrawn and that the bundle has the checksum the server has for it.
type MarketplaceVersionMeta struct {
	Id      string `json:"id"`
	Version string `json:"version"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Sha256  string `json:"sha256"`
}
