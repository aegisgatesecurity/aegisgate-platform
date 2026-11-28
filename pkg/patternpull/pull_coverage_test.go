// SPDX-License-Identifier: Apache-2.0
// patternpull + anonmetrics residual branch coverage.

package patternpull

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/detectors"
)

func TestPull_304AndErrorBranches(t *testing.T) {
	t.Run("304 not modified", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotModified)
		}))
		defer srv.Close()
		p := New(srv.URL)
		p.lastUpdated = "some-etag"
		res, err := p.Pull()
		if err != nil {
			t.Fatalf("304 pull: %v", err)
		}
		if res == nil || !res.FromCache {
			t.Errorf("304: %+v, want FromCache=true", res)
		}
		// And PullAndRegister on a 304 registers nothing.
		n, err := p.PullAndRegister()
		if err != nil || n != 0 {
			t.Errorf("PullAndRegister on 304: %d %v", n, err)
		}
	})

	t.Run("401 unauthorized", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()
		if _, err := New(srv.URL).Pull(); err == nil {
			t.Error("401: want error")
		}
	})

	t.Run("non-200 status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		if _, err := New(srv.URL).Pull(); err == nil {
			t.Error("500: want error")
		}
	})

	t.Run("garbage body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "this is not json")
		}))
		defer srv.Close()
		if _, err := New(srv.URL).Pull(); err == nil {
			t.Error("garbage: want error")
		}
	})

	t.Run("unreachable server", func(t *testing.T) {
		p := New("http://127.0.0.1:1")
		if _, err := p.Pull(); err == nil {
			t.Error("unreachable: want error")
		}
		if err := p.Healthz(); err == nil {
			t.Error("Healthz unreachable: want error")
		}
	})

	t.Run("malformed URL", func(t *testing.T) {
		// A space in the URL makes http.NewRequest fail outright.
		p := New("http://127.0.0.1:1/ bad")
		if _, err := p.Pull(); err == nil {
			t.Error("bad URL: want error")
		}
	})
}

func TestPullAndRegister_EmptyPatternsAndRegistrationFailure(t *testing.T) {
	// Valid response, zero patterns: register nothing, no error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"api_version":"v1","pattern_set":{"version":"v1","patterns":[]},"updated_at":"t"}`)
	}))
	defer srv.Close()
	n, err := New(srv.URL).PullAndRegister()
	if err != nil || n != 0 {
		t.Errorf("zero patterns: %d %v", n, err)
	}

	// Registration failure: a pattern with an invalid regex.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"api_version":"v1","pattern_set":{"version":"v1","patterns":[{"id":"b1","name":"bad_regex","regex":"(unclosed","severity":"high"}]},"updated_at":"t"}`)
	}))
	defer srv2.Close()
	detectors.ResetCustomPatterns()
	if _, err := New(srv2.URL).PullAndRegister(); err == nil {
		t.Error("invalid regex registration: want error")
	}
	detectors.ResetCustomPatterns()
}
