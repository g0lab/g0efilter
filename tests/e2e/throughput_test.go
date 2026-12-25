package e2e_test

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	throughputRounds       = 7
	throughputBulkBytes    = "1073741824"
	throughputRequests     = 300
	throughputConcurrency  = 8
	defaultThroughputRatio = "0.7"
	defaultCPURatio        = "1.3"
	defaultMemoryRatio     = "1.2"

	// The anchor stays put while releases move on, so its limits leave room for
	// slowdowns since accepted as well as for noise.
	anchorThroughputRatio = 0.6
	anchorCPURatio        = 1.5
	anchorMemoryRatio     = 1.4

	stressRounds      = 3
	stressRequests    = 2000
	stressConcurrency = 64
	stressStreams     = 2
	// memorySlack absorbs garbage-collection timing, which on a heap this small is a
	// large share of it; minComparableCPU is below what a stressed proxy spends.
	memorySlack      = 8 << 20
	minComparableCPU = 0.05
)

type throughputMetric struct {
	name    string
	measure func(t *testing.T, s *harness.Stack, b *harness.BulkServer) float64
}

// baseline is an image the candidate is held to, and the limits it is held to.
type baseline struct {
	name, image             string
	throughput, cpu, memory float64
}

// miss is a check the candidate failed against a baseline, and by how much.
type miss struct{ check, detail string }

// bench holds a stack and bulk server per image, the candidate's first.
type bench struct {
	mode    harness.FilterMode
	limit   int64
	names   []string
	images  []string
	stacks  []*harness.Stack
	servers []*harness.BulkServer
}

// started returns b with a new stack and server for each indexed image.
func (b bench) started(t *testing.T, indexes []int) bench {
	t.Helper()

	b.stacks = make([]*harness.Stack, len(b.images))
	b.servers = make([]*harness.BulkServer, len(b.images))

	for _, i := range indexes {
		cfg := harness.BaselineConfig(t, b.mode)
		cfg.AgentImage = b.images[i]
		cfg.AgentMemoryLimit = strconv.FormatInt(b.limit, 10)

		b.stacks[i] = harness.StartStack(t, cfg)
		b.servers[i] = harness.StartBulkServer(t, b.stacks[i])
		b.stacks[i].WritePolicyAndWait(t, throughputPolicy(b.mode, b.servers[i].IP))
	}

	return b
}

// checkCandidateSurvived is never measured again: running out of memory is no noise.
func (b bench) checkCandidateSurvived(t *testing.T) {
	t.Helper()

	if running, restarts := b.stacks[0].AgentHealth(t); !running || restarts > 0 || b.stacks[0].AgentOOMKilled(t) {
		t.Errorf("the candidate did not survive the load under its shipped %d MiB limit: running=%v restarts=%d",
			harness.MiB(b.limit), running, restarts)
	}
}

// TestPhase31Throughput holds the candidate's throughput to the last release's on the
// same host, round by round; the README's Throughput section says what.
func TestPhase31Throughput(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	baselines := throughputBaselines(t)
	b := bench{
		mode: mode, limit: harness.PackagedMemoryLimit(t),
		names: []string{"candidate"}, images: []string{harness.ProductionImage()},
	}

	for _, base := range baselines {
		b.names = append(b.names, base.name)
		b.images = append(b.images, base.image)
	}

	b = b.started(t, indexesOf(b.images))

	for _, metric := range throughputMetrics() {
		confirmed(t, b, baselines,
			func(b bench, indexes []int) [][]float64 { return b.roundThroughput(t, metric, indexes) },
			func(candidate, base []float64, against baseline) []miss {
				ratios := pairedRatios(candidate, base)
				ratio := median(ratios)
				t.Logf("%s against %s: rounds %s, median %.0f%%", metric.name, against.name,
					percentages(ratios), 100*ratio)

				if ratio >= against.throughput {
					return nil
				}

				return []miss{{metric.name, fmt.Sprintf("median %.0f%% of %s's, under the %.0f%% floor",
					100*ratio, against.name, 100*against.throughput)}}
			})
	}

	confirmed(t, b, baselines,
		func(b bench, indexes []int) [][]stressSample { return b.stressed(t, indexes) }, stressMisses(t))
	b.checkCandidateSurvived(t)

	if mode == harness.FilterModeHTTPS {
		s, server := b.stacks[0], b.servers[0]

		for _, path := range []struct{ name, proxied, direct string }{
			{"HTTPS", "https://" + harness.BulkName, "https://" + harness.BulkName + ":8443"},
			{"HTTP", "http://" + harness.BulkName, "http://" + harness.BulkName + ":8080"},
		} {
			proxied := s.BulkRate(t, server, path.proxied+"/bytes/"+throughputBulkBytes)
			direct := s.BulkRate(t, server, path.direct+"/bytes/"+throughputBulkBytes)
			t.Logf("%s through the proxy runs at %.0f%% of the direct path (%.4g and %.4g bytes/s)",
				path.name, 100*proxied/direct, proxied, direct)
		}
	}
}

// throughputBaselines lists what the candidate is held to: the last release, and with
// E2E_ANCHOR=true the anchor release too.
func throughputBaselines(t *testing.T) []baseline {
	t.Helper()

	baselines := []baseline{{
		name:       "the last release",
		image:      harness.ReleaseImage,
		throughput: envRatio(t, "E2E_MIN_THROUGHPUT_RATIO", defaultThroughputRatio),
		cpu:        envRatio(t, "E2E_MAX_CPU_RATIO", defaultCPURatio),
		memory:     envRatio(t, "E2E_MAX_MEMORY_RATIO", defaultMemoryRatio),
	}}

	if strings.EqualFold(harness.Env("E2E_ANCHOR", ""), "true") {
		baselines = append(baselines, baseline{
			name: "the anchor release", image: harness.AnchorImage,
			throughput: anchorThroughputRatio, cpu: anchorCPURatio, memory: anchorMemoryRatio,
		})
	}

	return baselines
}

func indexesOf(images []string) []int {
	indexes := make([]int, len(images))
	for i := range indexes {
		indexes[i] = i
	}

	return indexes
}

// confirmed measures every image, then the candidate and each baseline it missed on new
// containers, as one pair can differ all run long, and fails each check missed both times.
func confirmed[S any](
	t *testing.T, b bench, baselines []baseline, measure func(b bench, indexes []int) []S,
	misses func(candidate, base S, against baseline) []miss,
) {
	t.Helper()

	// Index 0 is the candidate's, i+1 baseline i's.
	first := measure(b, indexesOf(b.images))
	missed := make([][]miss, len(baselines))
	again := []int{0}

	for i, against := range baselines {
		missed[i] = misses(first[0], first[i+1], against)

		for _, m := range missed[i] {
			t.Logf("%s: %s; measuring again on new containers to confirm", m.check, m.detail)
		}

		if len(missed[i]) > 0 {
			again = append(again, i+1)
		}
	}

	if len(again) == 1 {
		return
	}

	fresh := b.started(t, again)
	second := measure(fresh, again)
	fresh.checkCandidateSurvived(t)

	for i, against := range baselines {
		if len(missed[i]) == 0 {
			continue
		}

		for _, m := range misses(second[0], second[i+1], against) {
			for _, before := range missed[i] {
				if before.check == m.check {
					t.Errorf("%s missed twice: %s, then %s", m.check, before.detail, m.detail)
				}
			}
		}
	}
}

// interleaved calls each once a round for every index, rotating which goes first so
// drift on the host falls on every image alike.
func interleaved(rounds int, indexes []int, each func(round, i int)) {
	for round := range rounds {
		for j := range indexes {
			each(round, indexes[(j+round)%len(indexes)])
		}
	}
}

// roundThroughput returns each indexed image's value in every round; indexes starts with
// the candidate's.
func (b bench) roundThroughput(t *testing.T, metric throughputMetric, indexes []int) [][]float64 {
	t.Helper()

	rounds := make([][]float64, len(b.stacks))
	for _, i := range indexes {
		rounds[i] = make([]float64, throughputRounds)
	}

	interleaved(throughputRounds, indexes, func(round, i int) {
		rounds[i][round] = metric.measure(t, b.stacks[i], b.servers[i])
	})

	for _, i := range indexes {
		t.Logf("%s, %s: %s", metric.name, b.names[i], formatted(rounds[i], "%.4g"))
	}

	return rounds
}

// pairedRatios divides each round's candidate value by the baseline's from the same
// round, which ran just before or after it, so drift on the host cancels within a pair.
func pairedRatios(candidate, base []float64) []float64 {
	ratios := make([]float64, 0, len(candidate))

	for round := range min(len(candidate), len(base)) {
		if base[round] > 0 {
			ratios = append(ratios, candidate[round]/base[round])
		}
	}

	return ratios
}

// median is the middle value, so one round the host disturbed cannot carry the verdict.
func median(values []float64) float64 {
	if len(values) == 0 {
		return math.NaN()
	}

	sorted := slices.Sorted(slices.Values(values))
	if len(sorted)%2 == 1 {
		return sorted[len(sorted)/2]
	}

	return (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
}

func percentages(ratios []float64) string {
	scaled := make([]float64, len(ratios))
	for i, ratio := range ratios {
		scaled[i] = 100 * ratio
	}

	return formatted(scaled, "%.0f%%")
}

func formatted(values []float64, format string) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = fmt.Sprintf(format, value)
	}

	return strings.Join(parts, ", ")
}

func throughputMetrics() []throughputMetric {
	return []throughputMetric{
		{"HTTPS bulk bytes/s", func(t *testing.T, s *harness.Stack, b *harness.BulkServer) float64 {
			t.Helper()

			return s.BulkRate(t, b, "https://"+harness.BulkName+"/bytes/"+throughputBulkBytes)
		}},
		{"HTTP bulk bytes/s", func(t *testing.T, s *harness.Stack, b *harness.BulkServer) float64 {
			t.Helper()

			return s.BulkRate(t, b, "http://"+harness.BulkName+"/bytes/"+throughputBulkBytes)
		}},
		{"new HTTPS connections/s", func(t *testing.T, s *harness.Stack, b *harness.BulkServer) float64 {
			t.Helper()

			return s.RequestRate(t, b, "https://"+harness.BulkName+"/", throughputRequests, throughputConcurrency)
		}},
	}
}

// throughputPolicy allows the bulk server by name, and in the modes that enforce
// port constraints its direct ports by address.
func throughputPolicy(mode harness.FilterMode, ip string) string {
	policy := "---\nallowlist:\n"
	if mode != harness.FilterModeDNS {
		policy += "  ips:\n    - 'tcp/" + ip + ":8080'\n    - 'tcp/" + ip + ":8443'\n"
	}

	return policy + "  domains:\n    - '" + harness.BulkName + "'\n"
}

// stressSample is one stressed round's rates and what the agent spent on it.
type stressSample struct {
	requests, bytes, cpuPerThousand float64
	peak                            harness.Usage
}

// stressed loads each indexed stack alike, under the memory limit the sidecar ships
// with, and returns every round of each; the README's Throughput section says what.
func (b bench) stressed(t *testing.T, indexes []int) [][]stressSample {
	t.Helper()

	rounds := make([][]stressSample, len(b.stacks))
	for _, i := range indexes {
		rounds[i] = make([]stressSample, stressRounds)
	}

	interleaved(stressRounds, indexes, func(round, i int) {
		sample := stressRound(t, b.stacks[i], b.servers[i])
		rounds[i][round] = sample

		t.Logf("under load, round %d, %s: %.4g conn/s, %.4g bytes/s, %.3g CPU s per 1000 conn, "+
			"peaks %d MiB in all, %d MiB its own, %d MiB socket buffers", round+1, b.names[i], sample.requests,
			sample.bytes, sample.cpuPerThousand, harness.MiB(sample.peak.Memory), harness.MiB(sample.peak.Anon),
			harness.MiB(sample.peak.Sock))
	})

	return rounds
}

// pairedBy is pairedRatios of one field of each stressed round.
func pairedBy(candidate, base []stressSample, field func(stressSample) float64) []float64 {
	return pairedRatios(roundValues(candidate, field), roundValues(base, field))
}

func roundValues(samples []stressSample, value func(stressSample) float64) []float64 {
	out := make([]float64, 0, len(samples))
	for _, sample := range samples {
		out = append(out, value(sample))
	}

	return out
}

// stressMisses checks the median of each round's ratios, every ratio from one round, so
// rates, CPU and memory always describe the same load.
func stressMisses(t *testing.T) func(candidate, base []stressSample, against baseline) []miss {
	t.Helper()

	return func(candidate, base []stressSample, against baseline) []miss {
		var misses []miss

		// check fails a metric whose median ratio passes limit, upward when over is set.
		check := func(name string, ratios []float64, limit float64, over bool, of string) {
			ratio := median(ratios)
			t.Logf("%s against %s: rounds %s, median %.0f%%", name, against.name, percentages(ratios), 100*ratio)

			if (over && ratio > limit) || (!over && ratio < limit) {
				misses = append(misses, miss{name, fmt.Sprintf("median %.0f%% of %s, past the %.0f%% limit",
					100*ratio, of, 100*limit)})
			}
		}

		releases := against.name + "'s"
		check("new HTTPS connections/s under load",
			pairedBy(candidate, base, func(s stressSample) float64 { return s.requests }), against.throughput, false, releases)
		check("bulk bytes/s under load",
			pairedBy(candidate, base, func(s stressSample) float64 { return s.bytes }), against.throughput, false, releases)

		// Where the agent is not on the data path it spends too little to compare.
		if cpu := cpuRatios(candidate, base); len(cpu) > 0 {
			check("CPU per 1000 connections", cpu, against.cpu, true, releases)
		}

		check("the agent's own peak memory under load", memoryRatios(candidate, base, against.memory), 1, true,
			fmt.Sprintf("the allowance, %.0f%% of %s own peak plus %d MiB", 100*against.memory, releases,
				harness.MiB(memorySlack)))

		return misses
	}
}

// cpuRatios pairs the rounds whose baseline spent enough CPU to compare.
func cpuRatios(candidate, base []stressSample) []float64 {
	var ratios []float64

	for round := range min(len(candidate), len(base)) {
		if base[round].cpuPerThousand >= minComparableCPU {
			ratios = append(ratios, candidate[round].cpuPerThousand/base[round].cpuPerThousand)
		}
	}

	return ratios
}

// memoryRatios is each round's candidate peak of its own memory over the baseline's scaled by
// limit, plus memorySlack; socket buffers follow throughput, which the rate checks judge.
func memoryRatios(candidate, base []stressSample, limit float64) []float64 {
	return pairedRatios(
		roundValues(candidate, func(s stressSample) float64 { return float64(s.peak.Anon) }),
		roundValues(base, func(s stressSample) float64 { return limit*float64(s.peak.Anon) + memorySlack }))
}

// Socket buffers swing with each round's throughput for either image alike, so the
// gate holds only what the agent allocates itself.
func TestTheMemoryGateHoldsTheAgentsOwnMemoryNotItsSocketBuffers(t *testing.T) {
	t.Parallel()

	sample := func(ownMiB, socketMiB int64) stressSample {
		return stressSample{peak: harness.Usage{
			Memory: (ownMiB + socketMiB) << 20, Anon: ownMiB << 20, Sock: socketMiB << 20,
		}}
	}
	release := []stressSample{sample(10, 4)}

	for _, tc := range []struct {
		name      string
		candidate stressSample
		within    bool
	}{
		{"socket buffers fifteen times the release's", sample(10, 60), true},
		{"its own memory past 120% of the release's plus 8 MiB", sample(25, 4), false},
	} {
		ratio := memoryRatios([]stressSample{tc.candidate}, release, 1.2)[0]
		if within := ratio <= 1; within != tc.within {
			t.Errorf("%s: ratio %.2f, within the allowance = %v, want %v", tc.name, ratio, within, tc.within)
		}
	}
}

func stressRound(t *testing.T, s *harness.Stack, b *harness.BulkServer) stressSample {
	t.Helper()

	before := s.AgentUsage(t)
	stop := s.SampleAgentMemory(t)

	requests, bytes := s.StressRate(t, b, "https://"+harness.BulkName+"/", stressRequests, stressConcurrency,
		"https://"+harness.BulkName+"/bytes/"+throughputBulkBytes, stressStreams)

	peak := stop()
	spent := s.AgentUsage(t).CPU - before.CPU

	return stressSample{
		requests: requests, bytes: bytes, peak: peak,
		cpuPerThousand: spent.Seconds() * 1000 / stressRequests,
	}
}

func envRatio(t *testing.T, name, fallback string) float64 {
	t.Helper()

	ratio, err := strconv.ParseFloat(harness.Env(name, fallback), 64)
	if err != nil || ratio <= 0 {
		t.Fatalf("%s must be a positive number: %v", name, err)
	}

	return ratio
}
