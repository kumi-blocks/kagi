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

package mcpself

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/kumi-blocks/kagi/conf"
	"github.com/kumi-blocks/kagi/object"
)

// SessionData represents session metadata
type SessionData struct {
	ExpireTime int64
}

// GetResourceMetadataUrl returns the RFC 9728 metadata URL that the WWW-Authenticate challenge of an MCP request points to
func GetResourceMetadataUrl(r *http.Request) string {
	host := r.Host
	scheme := "https"
	if !strings.Contains(host, ".") {
		// localhost:8000 or computer-name:80
		scheme = "http"
	}

	url := fmt.Sprintf("%s://%s%s/.well-known/oauth-protected-resource", scheme, host, conf.GetBasePath())
	if strings.HasPrefix(r.URL.Path, "/api/server/") || (object.IsBuiltinMcpPath(r.URL.Path) && r.URL.Path != "/api/mcp") {
		url += r.URL.EscapedPath()
	}
	return url
}
