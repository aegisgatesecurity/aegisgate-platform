package lensbackend

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Coverage 95% stretch: purgeStore — the deeper retention lift.
// First-run (missing file), old-event purge with atomic rewrite,
// send_anyway action filtering, and the corrupt-line fail-safe.
func writeEvents(t *testing.T, dir string, lines ...string) {
	t.Helper()
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readEvents(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func TestPurgeStoreFirstRun(t *testing.T) {
	dir := t.TempDir()
	rs := newRetentionState(dir, time.Hour, time.Hour, nil, slogForTest(filepath.Join(dir, "r.log")))
	if n := rs.purgeOldEvents(context.Background()); n != 0 {
		t.Fatalf("missing events file must purge 0, got %d", n)
	}
}

func TestPurgeOldEvents(t *testing.T) {
	dir := t.TempDir()
	rs := newRetentionState(dir, time.Hour, 24*time.Hour, nil, slogForTest(filepath.Join(dir, "r.log"))) // eventRetention=1h
	now := time.Now().Unix()
	writeEvents(t, dir,
		`{"timestamp":`+itoa64(now-7200)+`,"user_action":"send_anyway"}`, // 2h old -> purged
		`{"timestamp":`+itoa64(now-7200)+`,"user_action":"cancel"}`,      // 2h old -> purged
		`{"timestamp":`+itoa64(now)+`,"user_action":"send_anyway"}`,      // fresh -> kept
	)
	purged := rs.purgeOldEvents(context.Background())
	if purged != 2 {
		t.Fatalf("want 2 purged, got %d", purged)
	}
	left := readEvents(t, dir)
	if len(left) != 1 || !strings.Contains(left[0], "send_anyway") {
		t.Fatalf("kept events wrong: %v", left)
	}
}

func TestPurgeSendAnywayEvents(t *testing.T) {
	dir := t.TempDir()
	rs := newRetentionState(dir, 90*24*time.Hour, time.Hour, nil, slogForTest(filepath.Join(dir, "r.log"))) // sendAnyway=1h
	now := time.Now().Unix()
	writeEvents(t, dir,
		`{"timestamp":`+itoa64(now-7200)+`,"user_action":"send_anyway"}`, // old send_anyway -> purged
		`{"timestamp":`+itoa64(now-7200)+`,"user_action":"cancel"}`,      // old but NOT send_anyway -> kept
		`{"timestamp":`+itoa64(now)+`,"user_action":"send_anyway"}`,      // fresh send_anyway -> kept
	)
	purged := rs.purgeSendAnywayEvents(context.Background())
	if purged != 1 {
		t.Fatalf("want 1 purged, got %d", purged)
	}
	if len(readEvents(t, dir)) != 2 {
		t.Fatalf("want 2 kept, got %v", readEvents(t, dir))
	}
}

func TestPurgeStoreCorruptLine(t *testing.T) {
	dir := t.TempDir()
	rs := newRetentionState(dir, time.Hour, time.Hour, nil, slogForTest(filepath.Join(dir, "r.log")))
	now := time.Now().Unix()
	writeEvents(t, dir,
		`{"timestamp":`+itoa64(now-7200)+`,"user_action":"cancel"}`, // purged before corruption
		`{not json`,
	)
	if n := rs.purgeOldEvents(context.Background()); n != 1 {
		t.Fatalf("corrupt line: purged-so-far = %d", n)
	}
	// No temp file left behind.
	if _, err := os.Stat(filepath.Join(dir, "events.jsonl.tmp")); !os.IsNotExist(err) {
		t.Fatal("temp file must be cleaned up on failure")
	}
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
