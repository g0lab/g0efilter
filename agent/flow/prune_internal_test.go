package flow

import (
	"strconv"
	"testing"
	"time"
)

// A busy proxy marks thousands of flows a second, so marking must not scan them all.
//
//nolint:paralleltest // owns the process-wide table
func TestMarkingAFlowSweepsTheTableOncePerWindow(t *testing.T) {
	stale := time.Now().Add(-2 * suppressWindow)

	recentSynthetic.mutex.Lock()
	recentSynthetic.pruned = time.Now()
	recentSynthetic.m["stale"] = stale
	recentSynthetic.mutex.Unlock()

	for i := range 1000 {
		MarkSynthetic("flow-" + strconv.Itoa(i))
	}

	if _, kept := recentSynthetic.m["stale"]; !kept {
		t.Fatal("the table was swept again within one window")
	}

	recentSynthetic.mutex.Lock()
	recentSynthetic.pruned = stale
	recentSynthetic.mutex.Unlock()

	MarkSynthetic("next-window")

	if _, kept := recentSynthetic.m["stale"]; kept {
		t.Error("a flow past the window was kept")
	}

	if !IsSyntheticRecent("flow-999") {
		t.Error("the sweep dropped a flow still within the window")
	}
}
