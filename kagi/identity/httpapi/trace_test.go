package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/propagation"
)

func TestAProblemOfTheRouterNamesTheTraceOfTheRequest(t *testing.T) {
	s := newServer(t)
	const traceID = "0af7651916cd43dd8448eb211c80319c"
	req := httptest.NewRequest(http.MethodGet, "/docs-of-another-service", nil)
	req = req.WithContext(propagation.TraceContext{}.Extract(req.Context(), propagation.MapCarrier{"traceparent": "00-" + traceID + "-b7ad6b7169203331-01"}))
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"trace_id":"`+traceID+`"`) {
		t.Fatalf("answer = %d %s, want 404 with the trace %s", rec.Code, rec.Body, traceID)
	}
}
