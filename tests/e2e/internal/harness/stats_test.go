package harness

import "testing"

// The agent's own memory and its socket buffers peak at different moments, so a peak
// read from the sample with the highest total would understate the other.
func TestEachSampledFigureKeepsItsOwnPeak(t *testing.T) {
	t.Parallel()

	samples := []Usage{
		{Memory: 40 << 20, Anon: 10 << 20, Sock: 28 << 20},
		{Memory: 30 << 20, Anon: 14 << 20, Sock: 14 << 20},
		{Memory: 35 << 20, Anon: 9 << 20, Sock: 30 << 20},
	}

	var peak Usage
	for _, sample := range samples {
		peak = peak.highest(sample)
	}

	want := Usage{Memory: 40 << 20, Anon: 14 << 20, Sock: 30 << 20}
	if peak != want {
		t.Errorf("peaks %+v, want %+v", peak, want)
	}
}
