package tracing

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Coverage 95% stretch: statusWriter Flush (delegating + non-delegating
// writers) and Unwrap (ResponseController path).
func TestStatusWriterFlush(t *testing.T) {
	// httptest.ResponseRecorder implements Flusher.
	rec := httptest.NewRecorder()
	sw := &statusWriter{ResponseWriter: rec, statusCode: 200}
	sw.Flush() // must not panic; delegates to the recorder
	// Non-flushing writer: Flush is a safe no-op.
	nonFlush := &statusWriter{ResponseWriter: nonFlusherWriter{h: http.Header{}}, statusCode: 200}
	nonFlush.Flush()
}

// nonFlusherWriter implements http.ResponseWriter but NOT http.Flusher.
type nonFlusherWriter struct{ h http.Header }

func (w nonFlusherWriter) Header() http.Header         { return w.h }
func (w nonFlusherWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w nonFlusherWriter) WriteHeader(int)             {}

// Unwrap must expose the underlying writer.
func TestStatusWriterUnwrap(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := &statusWriter{ResponseWriter: rec, statusCode: 200}
	if sw.Unwrap() != rec {
		t.Fatal("Unwrap must return the underlying ResponseWriter")
	}
}
