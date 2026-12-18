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

// ComplianceItem is one check of an organization's settings against a requirement of the MLPS 2.0 level 3 (等保 2.0
// 三级, GB/T 22239-2019) or the Chinese cryptography evaluation (密评, GB/T 39786-2021)
type ComplianceItem struct {
	Category    string `json:"category"`
	Title       string `json:"title"`
	Requirement string `json:"requirement"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
}

const (
	ComplianceStatusPass = "pass"
	ComplianceStatusWarn = "warn"
	ComplianceStatusFail = "fail"
)

type ComplianceReport struct {
	Organization string            `json:"organization"`
	CreatedTime  string            `json:"createdTime"`
	Pass         int               `json:"pass"`
	Warn         int               `json:"warn"`
	Fail         int               `json:"fail"`
	Items        []*ComplianceItem `json:"items"`
}
