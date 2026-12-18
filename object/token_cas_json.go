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

type CasJsonResponse struct {
	ServiceResponse CasJsonServiceResponse `json:"serviceResponse"`
}

type CasJsonServiceResponse struct {
	AuthenticationSuccess *CasJsonAuthenticationSuccess `json:"authenticationSuccess,omitempty"`
	AuthenticationFailure *CasJsonFailure               `json:"authenticationFailure,omitempty"`
	ProxySuccess          *CasJsonProxySuccess          `json:"proxySuccess,omitempty"`
	ProxyFailure          *CasJsonFailure               `json:"proxyFailure,omitempty"`
}

type CasJsonAuthenticationSuccess struct {
	User                string                 `json:"user"`
	ProxyGrantingTicket string                 `json:"proxyGrantingTicket,omitempty"`
	Proxies             []string               `json:"proxies,omitempty"`
	Attributes          map[string]interface{} `json:"attributes,omitempty"`
}

type CasJsonFailure struct {
	Code        string `json:"code"`
	Description string `json:"description"`
}

type CasJsonProxySuccess struct {
	ProxyTicket string `json:"proxyTicket"`
}
