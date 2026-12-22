//go:build integration

package e2e

import (
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	collector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const callerTraceID = "0af7651916cd43dd8448eb211c80319c"

// traceCollector is an OpenTelemetry collector that keeps the spans of callerTraceID.
type traceCollector struct {
	endpoint string
	mu       sync.Mutex
	names    []string
	raw      strings.Builder
}

func startCollector(t *testing.T) *traceCollector {
	t.Helper()
	c := &traceCollector{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/traces", c.receiveTraces)
	mux.HandleFunc("/", func(http.ResponseWriter, *http.Request) {})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	c.endpoint = server.URL
	return c
}

func (c *traceCollector) receiveTraces(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var export collector.ExportTraceServiceRequest
	if err = proto.Unmarshal(body, &export); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, resource := range export.ResourceSpans {
		for _, scope := range resource.ScopeSpans {
			for _, span := range scope.Spans {
				if hex.EncodeToString(span.TraceId) == callerTraceID {
					c.names = append(c.names, span.Name)
					c.raw.WriteString(protojson.Format(span))
				}
			}
		}
	}
}

func (c *traceCollector) read() ([]string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.names), c.raw.String()
}

// checkTraces calls /v1 and the protocol as the console does, with its trace: both continue it, and no span keeps the
// query of the URL.
func checkTraces(t *testing.T, f startedFork, c *traceCollector, token string) {
	t.Helper()
	send := func(method, address string) string {
		req, err := http.NewRequest(method, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Traceparent", "00-"+callerTraceID+"-b7ad6b7169203331-01")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	if problem := send(http.MethodGet, f.api+"/v1/no-such-route"); !strings.Contains(problem, callerTraceID) {
		t.Errorf("the problem does not name the trace: %s", problem)
	}
	send(http.MethodGet, f.api+"/v1/users")
	send(http.MethodPost, f.idp+"/api/login/oauth/access_token?"+url.Values{"client_secret": {"only-in-the-url"}}.Encode())

	want := []string{"GET /v1/users", "POST /api/login/oauth/access_token"}
	deadline := time.Now().Add(30 * time.Second)
	for {
		names, raw := c.read()
		if !slices.ContainsFunc(want, func(name string) bool { return !slices.Contains(names, name) }) {
			if strings.Contains(raw, "only-in-the-url") {
				t.Error("a span keeps the query of the URL")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("spans in the trace = %v, want %v", names, want)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
