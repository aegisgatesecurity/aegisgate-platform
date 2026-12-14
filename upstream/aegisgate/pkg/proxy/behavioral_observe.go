// SPDX-License-Identifier: Apache-2.0
//
// Behavioral observation stream — soak telemetry item 1 (2026-12-14).
//
// PUBLICATION-GRADE SHADOW TELEMETRY, MONITOR-ONLY, NO PII: this stream
// records one JSON line per SCORED exchange (not just anomalies) so the
// offline soak analysis can reconstruct the full score distribution, the
// baseline-maturity curve, and the per-feature z-score evolution for every
// client. It records client IPs (pseudonymous rig personas) but NEVER
// payloads, headers, or message content — no PII beyond the IP the proxy
// already keys its per-source counters by. It is append-only JSONL: one
// line per scored exchange, volume-safe (a bounded, fixed-size record per
// exchange, no rotation state in-process). The stream is DEFAULT
// DISABLED (empty path) and never influences a request decision — a write
// failure disables the stream and logs; the exchange still completes.

package proxy

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	platformbehavioral "github.com/aegisgatesecurity/aegisgate-platform/pkg/behavioral"
)

// jsonFloat is a float64 that marshals NON-FINITE values (+Inf/-Inf/NaN) as
// JSON null instead of failing the whole record. The burst-factor feature
// can legitimately reach +Inf when two requests land in the same clock
// instant (elapsed window = 0); academic-grade telemetry must emit the
// line, not lose the exchange.
type jsonFloat float64

// MarshalJSON renders finite values normally and non-finite values as null.
func (f jsonFloat) MarshalJSON() ([]byte, error) {
	v := float64(f)
	if math.IsInf(v, 0) || math.IsNaN(v) {
		return []byte("null"), nil
	}
	return json.Marshal(v)
}

// behavioralObservationRecord is the per-observation shadow record emitted
// on EVERY scored exchange. Field order and names are the soak contract
// (offline analysis parses them positionally-agnostically by JSON key).
type behavioralObservationRecord struct {
	// TimestampUTC is the exchange-completion time, RFC 3339 UTC.
	TimestampUTC string `json:"timestamp_utc"`
	// ClientIP is the proxy's trusted-gate-resolved client identity.
	ClientIP string `json:"client_ip"`
	// FeatureVector carries ALL 11 feature values in profile order
	// (4b v1's 8 + behavioral P1's 3 per-source counters). Non-finite
	// values marshal as null.
	FeatureVector []jsonFloat `json:"feature_vector"`
	// Score is the detector's normalized anomaly score for this exchange.
	Score jsonFloat `json:"score"`
	// Anomaly is true when the score crossed the alert cutoff.
	Anomaly bool `json:"anomaly"`
	// Confidence is the baseline maturity at scoring time
	// (provisional/established).
	Confidence string `json:"confidence"`
	// TopFeature is the name of the highest-z feature this exchange.
	TopFeature string `json:"top_feature"`
	// TopZ is that feature's z-score.
	TopZ jsonFloat `json:"top_z"`
	// ObservationsSoFar is the number of scored exchanges observed for
	// THIS client including this one (per-client baseline maturity).
	ObservationsSoFar int `json:"observations_so_far"`
}

// behavioralObserver is the append-only JSONL writer behind the stream.
// Writes are mutex-guarded so concurrent exchanges serialize cleanly; the
// file is opened once with O_APPEND|O_CREATE (one line per write).
type behavioralObserver struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

// newBehavioralObserver opens (creating if needed) the observation log for
// appending. The parent directory is created when missing so a fresh soak
// deployment does not need a pre-seeded volume.
func newBehavioralObserver(path string) (*behavioralObserver, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("behavioral observation log: mkdir %s: %w", dir, err)
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, fmt.Errorf("behavioral observation log: open %s: %w", path, err)
	}
	return &behavioralObserver{f: f, path: path}, nil
}

// write appends one JSON line for a scored exchange. Errors are returned to
// the caller (the monitor logs and disables the stream on failure — it
// never fails the exchange).
func (o *behavioralObserver) write(rec behavioralObservationRecord) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, err := o.f.Write(append(line, '\n')); err != nil {
		return err
	}
	return nil
}

// close closes the underlying file.
func (o *behavioralObserver) close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.f.Close()
}

// enableObservationLog turns on the observation stream for this monitor
// (soak telemetry item 1). Called once at proxy construction when
// Options.BehavioralObservationLog is set; the stream is disabled by
// default (nil observer).
func (m *behavioralMonitor) enableObservationLog(path string) error {
	if m == nil || path == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.observer != nil {
		return nil // already enabled
	}
	o, err := newBehavioralObserver(path)
	if err != nil {
		return err
	}
	m.observer = o
	return nil
}

// observationLogEnabled reports whether the stream is on (tests + stats).
func (m *behavioralMonitor) observationLogEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.observer != nil
}

// toJSONFloats copies the feature vector into JSON-safe floats.
func toJSONFloats(fv platformbehavioral.FeatureVector) []jsonFloat {
	out := make([]jsonFloat, len(fv))
	for i, v := range fv {
		out[i] = jsonFloat(v)
	}
	return out
}

// emitObservation writes the per-exchange shadow record. Called from
// OnResponseComplete on EVERY scored exchange — anomaly or not. A write
// failure is logged and DISABLES the stream (fail-visible, never
// fail-closed: the exchange already completed).
func (m *behavioralMonitor) emitObservation(client string, fv platformbehavioral.FeatureVector, res platformbehavioral.Result, exchanges int) {
	m.mu.Lock()
	o := m.observer
	m.mu.Unlock()
	if o == nil {
		return
	}
	rec := behavioralObservationRecord{
		TimestampUTC:      m.now().UTC().Format(time.RFC3339),
		ClientIP:          client,
		FeatureVector:     toJSONFloats(fv),
		Score:             jsonFloat(res.Score),
		Anomaly:           res.Anomaly,
		Confidence:        string(res.Confidence),
		TopFeature:        res.TopFeature,
		TopZ:              jsonFloat(res.TopZ),
		ObservationsSoFar: exchanges,
	}
	if err := o.write(rec); err != nil {
		slog.Error("behavioral observation stream disabled after write failure",
			"path", o.path,
			"error", err,
		)
		m.mu.Lock()
		if m.observer == o {
			m.observer = nil
		}
		m.mu.Unlock()
	}
}
