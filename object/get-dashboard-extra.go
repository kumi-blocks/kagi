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

// ProviderTypeCount holds a provider type label and its count.
type ProviderTypeCount struct {
	Type  string `json:"type"`
	Count int64  `json:"count"`
}

// MfaCoverageData holds the MFA adoption statistics for users.
type MfaCoverageData struct {
	Enabled  int64 `json:"enabled"`
	Disabled int64 `json:"disabled"`
	Total    int64 `json:"total"`
}

// DayCount holds a date and the number of login events on that day.
type DayCount struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

// LoginHeatmapData holds login activity aggregated by calendar day over the past year.
type LoginHeatmapData struct {
	Data      []DayCount `json:"data"`
	MaxCount  int        `json:"maxCount"`
	DateRange [2]string  `json:"dateRange"`
}
