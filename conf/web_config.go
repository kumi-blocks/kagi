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

package conf

import "sync/atomic"

// showCloudPromotion mirrors the global setting of the same name, which lives in the database this package cannot read
var showCloudPromotion atomic.Bool

func SetShowCloudPromotion(show bool) {
	showCloudPromotion.Store(show)
}

type customHtmlAllowed struct {
	tags []string
	urls []string
}

// customHtmlAllowedState mirrors the global settings of what organization admins may use in custom HTML
var customHtmlAllowedState atomic.Pointer[customHtmlAllowed]

func SetCustomHtmlAllowed(tags []string, urls []string) {
	customHtmlAllowedState.Store(&customHtmlAllowed{tags: tags, urls: urls})
}

// GetCustomHtmlAllowedTags returns the elements that organization admins may use in the custom HTML of
// applications besides the built-in ones, set in the global settings. A script still needs custom scripts enabled.
func GetCustomHtmlAllowedTags() []string {
	res := []string{}
	if state := customHtmlAllowedState.Load(); state != nil {
		for _, tag := range state.tags {
			if tag != "script" {
				res = append(res, tag)
			}
		}
	}
	return res
}

// GetCustomHtmlAllowedUrls returns the URL prefixes, set in the global settings, from which organization admins
// may load images, fonts, frames and other files in the custom HTML and CSS of applications
func GetCustomHtmlAllowedUrls() []string {
	if state := customHtmlAllowedState.Load(); state != nil {
		return state.urls
	}
	return nil
}
