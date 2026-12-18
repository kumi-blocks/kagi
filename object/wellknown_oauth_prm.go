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
	"fmt"
	"net/url"
	"strings"
)

// OauthProtectedResourceMetadata represents RFC 9728 OAuth 2.0 Protected Resource Metadata
type OauthProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	ResourceSigningAlg     []string `json:"resource_signing_alg_values_supported,omitempty"`
	ResourceDocumentation  string   `json:"resource_documentation,omitempty"`
}

// McpScopesSupported are the scopes that Casdoor's MCP server advertises, "read" and "write" grant all its tools
var McpScopesSupported = []string{"openid", "profile", "email", "read", "write"}

// IsBuiltinMcpPath reports whether a request path is the built-in MCP server: "/api/mcp" or "/api/mcp/orgs/:organization"
func IsBuiltinMcpPath(urlPath string) bool {
	if urlPath == "/api/mcp" {
		return true
	}

	organizationName, ok := strings.CutPrefix(urlPath, "/api/mcp/orgs/")
	return ok && organizationName != "" && !strings.Contains(organizationName, "/")
}

// GetServerProxyUrl returns the URL MCP clients connect to for an MCP server behind the proxy of Casdoor
func GetServerProxyUrl(host string, owner string, name string) string {
	_, originBackend := getOriginFromHost(host)
	return fmt.Sprintf("%s/api/server/%s/%s", originBackend, url.PathEscape(owner), url.PathEscape(name))
}

// IsBuiltinMcpResource reports whether an RFC 8707 resource indicator names the built-in MCP server "/api/mcp": the
// resource of the global, an organization's or an application's protected resource metadata, or the URL of the MCP
// endpoint itself
func IsBuiltinMcpResource(host string, resource string) bool {
	_, originBackend := getOriginFromHost(host)
	originBackend = strings.TrimSuffix(originBackend, "/")
	resource = strings.TrimSuffix(resource, "/")

	if resource == originBackend || resource == originBackend+"/api/mcp" {
		return true
	}

	if organizationName, ok := strings.CutPrefix(resource, originBackend+"/api/mcp/orgs/"); ok {
		return organizationName != "" && !strings.Contains(organizationName, "/")
	}

	applicationName, ok := strings.CutPrefix(resource, originBackend+"/.well-known/")
	return ok && applicationName != "" && !strings.Contains(applicationName, "/")
}
