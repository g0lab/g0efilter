package e2e_test

import (
	"fmt"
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
	names   []string
	stacks  []*harness.Stack
	servers []*harness.BulkServer
}

// TestPhase31Throughput holds the candidate's throughput to the last release's on the
// same host, best of alternating rounds; the README's Throughput section says what.
func TestPhase31Throughput(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	baselines := throughputBaselines(t)
	limit := harness.PackagedMemoryLimit(t)

	images := make([]string, 0, len(baselines)+1)
	images = append(images, harness.ProductionImage())
	b := bench{names: make([]string, 0, len(baselines)+1)}
	b.names = append(b.names, "candidate")

	for _, base := range baselines {
		images = append(images, base.image)
		b.names = append(b.names, base.name)
	}

	for _, image := range images {
		cfg := harness.BaselineConfig(t, mode)
		cfg.AgentImage = image
		cfg.AgentMemoryLimit = strconv.FormatInt(limit, 10)

		s := harness.StartStack(t, cfg)
		server := harness.StartBulkServer(t, s)
		s.WritePolicyAndWait(t, throughputPolicy(mode, server.IP))

		b.stacks = append(b.stacks, s)
		b.servers = append(b.servers, server)
	}

	for _, metric := range throughputMetrics() {
		confirmed(t, baselines,
			func(indexes []int) []float64 { return b.bestThroughput(t, metric, indexes) },
			func(candidate, base float64, against baseline) []miss {
				if candidate >= against.throughput*base {
					return nil
				}

				return []miss{{metric.name, fmt.Sprintf("%.0f%% of %s's, under the %.0f%% floor",
					100*candidate/base, against.name, 100*against.throughput)}}
			})
	}

	confirmed(t, baselines, func(indexes []int) []stressSample { return b.stressed(t, indexes) }, stressMisses)

	// Running out of memory is no noise, so it is never measured again.
	if running, restarts := b.stacks[0].AgentHealth(t); !running || restarts > 0 || b.stacks[0].AgentOOMKilled(t) {
		t.Errorf("the candidate did not survive the load under its shipped %d MiB limit: running=%v restarts=%d",
			harness.MiB(limit), running, restarts)
	}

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

// confirmed measures every image, then again only the candidate and each baseline it
// missed, and fails each check missed both times. Index 0 is the candidate's, i+1 baseline i's.
func confirmed[S any](
	t *testing.T, baselines []baseline, measure func(indexes []int) []S,
	misses func(candidate, base S, against baseline) []miss,
) {
	t.Helper()

	all := make([]int, len(baselines)+1)
	for i := range all {
		all[i] = i
	}

	first := measure(all)
	missed := make([][]miss, len(baselines))
	again := []int{0}

	for i, against := range baselines {
		missed[i] = misses(first[0], first[i+1], against)

		for _, m := range missed[i] {
			t.Logf("%s: %s; measuring again to confirm", m.check, m.detail)
		}

		if len(missed[i]) > 0 {
			again = append(again, i+1)
		}
	}

	if len(again) == 1 {
		return
	}

	second := measure(again)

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

// bestThroughput returns each indexed image's best of throughputRounds; indexes
// starts with the candidate's.
func (b bench) bestThroughput(t *testing.T, metric throughputMetric, indexes []int) []float64 {
	t.Helper()

	best := make([]float64, len(b.stacks))

	interleaved(throughputRounds, indexes, func(_, i int) {
		best[i] = max(best[i], metric.measure(t, b.stacks[i], b.servers[i]))
	})

	var line strings.Builder

	fmt.Fprintf(&line, "%s: candidate %.4g", metric.name, best[0])

	for _, i := range indexes[1:] {
		fmt.Fprintf(&line, ", %s %.4g (%.0f%%)", b.names[i], best[i], 100*best[0]/best[i])
	}

	t.Log(line.String())

	return best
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
	peak                            int64
	peakUsage                       harness.Usage
}

// stressed loads each indexed stack alike, under the memory limit the sidecar ships
// with, and returns each one's best rounds; the README's Throughput section says what.
func (b bench) stressed(t *testing.T, indexes []int) []stressSample {
	t.Helper()

	best := make([]stressSample, len(b.stacks))
	worst := make([]harness.Usage, len(b.stacks))

	interleaved(stressRounds, indexes, func(round, i int) {
		sample := stressRound(t, b.stacks[i], b.servers[i])
		if sample.peak > worst[i].Memory {
			worst[i] = sample.peakUsage
		}

		if round == 0 {
			best[i] = sample

			return
		}

		best[i].requests = max(best[i].requests, sample.requests)
		best[i].bytes = max(best[i].bytes, sample.bytes)
		best[i].cpuPerThousand = min(best[i].cpuPerThousand, sample.cpuPerThousand)
		best[i].peak = min(best[i].peak, sample.peak)
	})

	for _, i := range indexes {
		t.Logf("under load, %s: %.4g conn/s, %.4g bytes/s, %.3g CPU s per 1000 conn, peak %d MiB, "+
			"worst %d MiB (process %d MiB, socket buffers %d MiB)",
			b.names[i], best[i].requests, best[i].bytes, best[i].cpuPerThousand, harness.MiB(best[i].peak),
			harness.MiB(worst[i].Memory), harness.MiB(worst[i].Anon), harness.MiB(worst[i].Sock))
	}

	return best
}

func stressMisses(candidate, base stressSample, against baseline) []miss {
	var misses []miss

	for _, rate := range []struct {
		name            string
		candidate, base float64
	}{
		{"new HTTPS connections/s under load", candidate.requests, base.requests},
		{"bulk bytes/s under load", candidate.bytes, base.bytes},
	} {
		if rate.candidate < against.throughput*rate.base {
			misses = append(misses, miss{rate.name, fmt.Sprintf("%.0f%% of %s's, under the %.0f%% floor",
				100*rate.candidate/rate.base, against.name, 100*against.throughput)})
		}
	}

	// Where the agent is not on the data path it spends too little to compare.
	if base.cpuPerThousand >= minComparableCPU && candidate.cpuPerThousand > against.cpu*base.cpuPerThousand {
		misses = append(misses, miss{"CPU per 1000 connections", fmt.Sprintf("%.0f%% of %s's, over the %.0f%% ceiling",
			100*candidate.cpuPerThousand/base.cpuPerThousand, against.name, 100*against.cpu)})
	}

	if allowed := int64(against.memory*float64(base.peak)) + memorySlack; candidate.peak > allowed {
		misses = append(misses, miss{"peak memory under load", fmt.Sprintf(
			"%d MiB, over %d MiB (%.0f%% of %s's %d MiB, plus %d MiB)", harness.MiB(candidate.peak),
			harness.MiB(allowed), 100*against.memory, against.name, harness.MiB(base.peak), harness.MiB(memorySlack))})
	}

	return misses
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
		requests: requests, bytes: bytes, peak: peak.Memory, peakUsage: peak,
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
