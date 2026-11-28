package incident

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-platform/pkg/correlation"
)

// Break-the-toys item 2: the incident engine becomes load-bearing when
// the alert-fusion stage wires proxy detections into ProcessEvent at
// volume. Hammer it concurrently: parallel event processing, rule
// mutation during processing, and the full lifecycle racing itself.
// Contract test — run under -race.

func newHammerEngine(t *testing.T, rules int) (*Engine, error) {
	t.Helper()
	ruleStore := NewInMemoryDetectionRuleStore()
	e := NewEngine(NewInMemoryIncidentStore(), NewInMemoryPlaybookStore(), ruleStore)
	ctx := context.Background()
	for i := 0; i < rules; i++ {
		if err := ruleStore.CreateRule(ctx, &DetectionRule{
			ID:         fmt.Sprintf("rule-%d", i),
			Name:       fmt.Sprintf("hammer rule %d", i),
			Enabled:    true,
			Source:     SourceCorrelation,
			Severity:   SeverityLow, // matches any event >= low
			EventTypes: []string{"detection"},
			AutoCreate: true,
		}); err != nil {
			return nil, fmt.Errorf("seed rule: %w", err)
		}
	}
	return e, nil
}

var hammerSeq atomic.Int64

func hammerEvent(agent, session string) *correlation.Event {
	return &correlation.Event{
		ID:        fmt.Sprintf("evt-%d", hammerSeq.Add(1)),
		Protocol:  "http",
		AgentID:   agent,
		SessionID: session,
		EventType: "detection",
		Timestamp: time.Now(),
		Severity:  "medium",
		Decision:  "block",
	}
}

func TestHammer_ConcurrentProcessEvent(t *testing.T) {
	e, err := newHammerEngine(t, 16)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if _, err := e.ProcessEvent(context.Background(),
					hammerEvent(fmt.Sprintf("agent-%d", i%16), fmt.Sprintf("s-%d-%d", g, i))); err != nil {
					t.Errorf("ProcessEvent: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	incs, err := e.ListIncidents(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(incs) == 0 {
		t.Fatal("1600 concurrent matching events produced zero incidents — engine dropped everything")
	}
	t.Logf("1600 events -> %d incidents", len(incs))
}

func TestHammer_RuleMutationDuringProcessing(t *testing.T) {
	e, err := newHammerEngine(t, 32)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ctx := context.Background()
		for i := 0; i < 300; i++ {
			rid := fmt.Sprintf("rule-%d", i%32)
			r, err := e.ruleStore.GetRule(ctx, rid)
			if err != nil {
				t.Errorf("GetRule: %v", err)
				return
			}
			r.Enabled = false
			if err := e.ruleStore.UpdateRule(ctx, r); err != nil {
				t.Errorf("UpdateRule(disable): %v", err)
				return
			}
			r.Enabled = true
			if err := e.ruleStore.UpdateRule(ctx, r); err != nil {
				t.Errorf("UpdateRule(enable): %v", err)
				return
			}
		}
		close(stop)
	}()
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			i := 0
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = e.ProcessEvent(context.Background(), hammerEvent(fmt.Sprintf("agent-%d", i%32), "s"))
				i++
			}
		}()
	}
	wg.Wait()
}

func TestHammer_ConcurrentLifecycle(t *testing.T) {
	e, err := newHammerEngine(t, 4)
	if err != nil {
		t.Fatal(err)
	}
	ids := make(chan string, 256)
	var creators sync.WaitGroup
	for g := 0; g < 4; g++ {
		creators.Add(1)
		go func(g int) {
			defer creators.Done()
			for i := 0; i < 50; i++ {
				inc, err := e.ProcessEvent(context.Background(),
					hammerEvent(fmt.Sprintf("agent-%d", i%4), fmt.Sprintf("s-%d-%d", g, i)))
				if err == nil && inc != nil {
					ids <- inc.ID
				}
			}
		}(g)
	}
	go func() { creators.Wait(); close(ids) }()
	var workers sync.WaitGroup
	for w := 0; w < 4; w++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for id := range ids {
				ctx := context.Background()
				_, _ = e.TriageIncident(ctx, id, SeverityHigh, "hammer")
				_ = e.EscalateIncident(ctx, id, "")
				_, _ = e.ResolveIncident(ctx, id, "hammer resolution")
			}
		}()
	}
	workers.Wait()
}
