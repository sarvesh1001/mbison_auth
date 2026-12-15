package obs

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/bhavikachhabra/mbison-auth/internal/db"
)

type Metrics struct {
	registry            *prometheus.Registry
	httpRequestsTotal   *prometheus.CounterVec
	httpRequestDuration *prometheus.HistogramVec
	httpInFlight        prometheus.Gauge
	workerRunsTotal     *prometheus.CounterVec
	auditEventsTotal    *prometheus.CounterVec
}

func NewMetrics(dbClient *db.Client) *Metrics {
	reg := prometheus.NewRegistry()

	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	m := &Metrics{
		registry: reg,

		httpRequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "mrstore",
				Name:      "http_requests_total",
				Help:      "Total HTTP requests processed, labeled by method, matched route, and status code.",
			},
			[]string{"method", "route", "status"},
		),

		httpRequestDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Namespace: "mrstore",
				Name:      "http_request_duration_seconds",
				Help:      "HTTP request latency distribution in seconds.",
				Buckets:   []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10},
			},
			[]string{"method", "route", "status"},
		),

		httpInFlight: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace: "mrstore",
				Name:      "http_requests_in_flight",
				Help:      "Current number of HTTP requests being served.",
			},
		),

		workerRunsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "mrstore",
				Name:      "worker_runs_total",
				Help:      "Total background worker executions by worker name and result.",
			},
			[]string{"worker", "result"},
		),

		// Audit events are counted in memory.
		// No PostgreSQL query is performed when Prometheus scrapes this metric.
		auditEventsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: "mrstore",
				Name:      "audit_events_total",
				Help:      "Total audit events recorded, labeled by action and entity_type.",
			},
			[]string{"action", "entity_type"},
		),
	}

	reg.MustRegister(
		m.httpRequestsTotal,
		m.httpRequestDuration,
		m.httpInFlight,
		m.workerRunsTotal,
		m.auditEventsTotal,
	)

	if dbClient != nil {
		reg.MustRegister(newPGXPoolCollector(dbClient))
	}

	return m
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{
		EnableOpenMetrics: true,
	})
}

func (m *Metrics) IncWorkerRun(worker, result string) {
	if m == nil {
		return
	}

	m.workerRunsTotal.WithLabelValues(worker, result).Inc()
}

// OnAuditLogged increments the audit event counter.
// Keep labels limited to action and entity_type.
// Never add company_id, entity_id, actor_id, or other unbounded identifiers.
func (m *Metrics) OnAuditLogged(action, entityType string) {
	if m == nil {
		return
	}

	m.auditEventsTotal.WithLabelValues(action, entityType).Inc()
}

func (m *Metrics) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.httpInFlight.Inc()
		defer m.httpInFlight.Dec()

		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)

		next.ServeHTTP(ww, r)

		status := ww.Status()
		if status == 0 {
			status = http.StatusOK
		}

		route := matchedRoutePattern(r, status)
		statusStr := strconv.Itoa(status)

		m.httpRequestsTotal.WithLabelValues(
			r.Method,
			route,
			statusStr,
		).Inc()

		m.httpRequestDuration.WithLabelValues(
			r.Method,
			route,
			statusStr,
		).Observe(time.Since(start).Seconds())
	})
}

// MetricsAuth protects /metrics with Bearer token auth when token is non-empty.
func MetricsAuth(token string, next http.Handler) http.Handler {
	expected := strings.TrimSpace(token)
	if expected == "" {
		return next
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		const prefix = "Bearer "

		if !strings.HasPrefix(hdr, prefix) {
			http.Error(
				w,
				http.StatusText(http.StatusUnauthorized),
				http.StatusUnauthorized,
			)
			return
		}

		got := strings.TrimSpace(hdr[len(prefix):])

		if subtle.ConstantTimeCompare(
			[]byte(got),
			[]byte(expected),
		) != 1 {
			http.Error(
				w,
				http.StatusText(http.StatusUnauthorized),
				http.StatusUnauthorized,
			)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func matchedRoutePattern(r *http.Request, status int) string {
	if rctx := chi.RouteContext(r.Context()); rctx != nil {
		if pat := rctx.RoutePattern(); pat != "" {
			return pat
		}
	}

	if status == http.StatusNotFound {
		return "unmatched"
	}

	return "unknown"
}

// pgxPoolCollector exports live pgxpool.Stat snapshots at Prometheus scrape time.
type pgxPoolCollector struct {
	db *db.Client

	acquiredConns        *prometheus.Desc
	idleConns            *prometheus.Desc
	totalConns           *prometheus.Desc
	constructingConns    *prometheus.Desc
	maxConns             *prometheus.Desc
	acquireCount         *prometheus.Desc
	acquireDurationSec   *prometheus.Desc
	emptyAcquireCount    *prometheus.Desc
	emptyAcquireWaitSec  *prometheus.Desc
	canceledAcquireCount *prometheus.Desc
}

func newPGXPoolCollector(dbClient *db.Client) *pgxPoolCollector {
	labels := []string{"pool"}

	return &pgxPoolCollector{
		db: dbClient,

		acquiredConns: prometheus.NewDesc(
			"mrstore_db_pool_acquired_conns",
			"Currently acquired connections in the pgx pool.",
			labels, nil,
		),

		idleConns: prometheus.NewDesc(
			"mrstore_db_pool_idle_conns",
			"Currently idle connections in the pgx pool.",
			labels, nil,
		),

		totalConns: prometheus.NewDesc(
			"mrstore_db_pool_total_conns",
			"Total connections currently in the pgx pool.",
			labels, nil,
		),

		constructingConns: prometheus.NewDesc(
			"mrstore_db_pool_constructing_conns",
			"Connections currently being constructed in the pgx pool.",
			labels, nil,
		),

		maxConns: prometheus.NewDesc(
			"mrstore_db_pool_max_conns",
			"Configured maximum connections in the pgx pool.",
			labels, nil,
		),

		acquireCount: prometheus.NewDesc(
			"mrstore_db_pool_acquire_count_total",
			"Cumulative count of successful connection acquires from the pgx pool.",
			labels, nil,
		),

		acquireDurationSec: prometheus.NewDesc(
			"mrstore_db_pool_acquire_duration_seconds_total",
			"Cumulative duration spent acquiring connections from the pgx pool.",
			labels, nil,
		),

		emptyAcquireCount: prometheus.NewDesc(
			"mrstore_db_pool_empty_acquire_count_total",
			"Cumulative count of acquires that waited because the pgx pool was empty.",
			labels, nil,
		),

		emptyAcquireWaitSec: prometheus.NewDesc(
			"mrstore_db_pool_empty_acquire_wait_seconds_total",
			"Cumulative wait time for acquires when the pgx pool was empty.",
			labels, nil,
		),

		canceledAcquireCount: prometheus.NewDesc(
			"mrstore_db_pool_canceled_acquire_count_total",
			"Cumulative count of connection acquires canceled by context.",
			labels, nil,
		),
	}
}

func (c *pgxPoolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.acquiredConns
	ch <- c.idleConns
	ch <- c.totalConns
	ch <- c.constructingConns
	ch <- c.maxConns
	ch <- c.acquireCount
	ch <- c.acquireDurationSec
	ch <- c.emptyAcquireCount
	ch <- c.emptyAcquireWaitSec
	ch <- c.canceledAcquireCount
}

func (c *pgxPoolCollector) Collect(ch chan<- prometheus.Metric) {
	if c.db == nil {
		return
	}

	if c.db.Pool() != nil {
		c.collectPool(ch, "primary", c.db.Stats())
	}

	if rs := c.db.ReadStats(); rs != nil {
		c.collectPool(ch, "read", rs)
	}
}

func (c *pgxPoolCollector) collectPool(
	ch chan<- prometheus.Metric,
	name string,
	st *pgxpool.Stat,
) {
	if st == nil {
		return
	}

	ch <- prometheus.MustNewConstMetric(
		c.acquiredConns, prometheus.GaugeValue,
		float64(st.AcquiredConns()), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.idleConns, prometheus.GaugeValue,
		float64(st.IdleConns()), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.totalConns, prometheus.GaugeValue,
		float64(st.TotalConns()), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.constructingConns, prometheus.GaugeValue,
		float64(st.ConstructingConns()), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.maxConns, prometheus.GaugeValue,
		float64(st.MaxConns()), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.acquireCount, prometheus.CounterValue,
		float64(st.AcquireCount()), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.acquireDurationSec, prometheus.CounterValue,
		st.AcquireDuration().Seconds(), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.emptyAcquireCount, prometheus.CounterValue,
		float64(st.EmptyAcquireCount()), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.emptyAcquireWaitSec, prometheus.CounterValue,
		st.EmptyAcquireWaitTime().Seconds(), name,
	)

	ch <- prometheus.MustNewConstMetric(
		c.canceledAcquireCount, prometheus.CounterValue,
		float64(st.CanceledAcquireCount()), name,
	)
}
