package obs

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func TestMetricsMiddlewareAndEndpoint(t *testing.T) {
	m := NewMetrics(nil)
	r := chi.NewRouter()
	r.Use(m.Middleware)
	r.Get("/items/{id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	r.Handle("/metrics", m.Handler())

	req := httptest.NewRequest(http.MethodGet, "/items/123e4567-e89b-12d3-a456-426614174000", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /items: status = %d, want 200", rec.Code)
	}

	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mRec := httptest.NewRecorder()
	r.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK {
		t.Fatalf("GET /metrics: status = %d, want 200", mRec.Code)
	}

	body := mRec.Body.String()
	if !strings.Contains(body, `mrstore_http_requests_total{method="GET",route="/items/{id}",status="200"} 1`) {
		t.Fatalf("expected route-grouped metric in /metrics output, got:\n%s", body)
	}
}

func TestMetricsAuth(t *testing.T) {
	h := MetricsAuth("secret-tok", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth: got %d, want 401", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer secret-tok")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("valid auth: got %d, want 200", rec2.Code)
	}
}

func TestRequestLoggerJSON(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(RequestLogger(log))
	r.Get("/ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ping", nil))

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("invalid json log: %v (%s)", err, buf.String())
	}
	if entry["msg"] != "http_request" || entry["route"] != "/ping" || int(entry["status"].(float64)) != 201 {
		t.Fatalf("unexpected log entry: %+v", entry)
	}
}

func TestAuditMetric(t *testing.T) {
	m := NewMetrics(nil)
	m.OnAuditLogged("stock.reverse", "stock_transaction")

	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `mrstore_audit_events_total{action="stock.reverse",entity_type="stock_transaction"} 1`) {
		t.Fatalf("expected audit metric in /metrics output, got:\n%s", rec.Body.String())
	}
}
