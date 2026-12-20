package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"
)

const memorySampleInterval = 200 * time.Millisecond

var errNoMemoryLimit = errors.New("no resources.limits.memory in Mi")

// Usage is a container's cumulative CPU time and working-set memory. Anon is the
// processes' own memory, the Go heap within it; Sock is the kernel's socket buffers.
type Usage struct {
	CPU    time.Duration
	Memory int64
	Anon   int64
	Sock   int64
}

//nolint:tagliatelle // Docker's own keys
type dockerStats struct {
	CPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
	} `json:"cpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
}

// dockerSocket is the unix socket Docker's API listens on: DOCKER_HOST's, else the default.
func dockerSocket() string {
	if path, ok := strings.CutPrefix(os.Getenv("DOCKER_HOST"), "unix://"); ok && path != "" {
		return path
	}

	return "/var/run/docker.sock"
}

// containerUsage reads Docker's stats API, which reads the cgroup from the host side,
// so it works for any image, the distroless release included.
func containerUsage(ctx context.Context, id string) (Usage, error) {
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", dockerSocket())
		},
	}}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://docker/containers/"+id+"/stats?stream=false&one-shot=true", nil)
	if err != nil {
		return Usage{}, fmt.Errorf("stats request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return Usage{}, fmt.Errorf("read stats: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	var stats dockerStats

	err = json.NewDecoder(resp.Body).Decode(&stats)
	if err != nil {
		return Usage{}, fmt.Errorf("decode stats: %w", err)
	}

	// The working set, as docker stats reports it: page cache the kernel can reclaim
	// is not the agent's to account for (cgroup v2 names it inactive_file, v1 total_).
	inactive := max(stats.MemoryStats.Stats["inactive_file"], stats.MemoryStats.Stats["total_inactive_file"])
	working := stats.MemoryStats.Usage - min(inactive, stats.MemoryStats.Usage)

	bounded := func(n uint64) int64 { return int64(min(n, uint64(1<<63-1))) }

	return Usage{
		CPU:    time.Duration(bounded(stats.CPUStats.CPUUsage.TotalUsage)),
		Memory: bounded(working),
		Anon:   bounded(max(stats.MemoryStats.Stats["anon"], stats.MemoryStats.Stats["total_rss"])),
		Sock:   bounded(stats.MemoryStats.Stats["sock"]),
	}, nil
}

// AgentUsage is the agent container's cumulative CPU time and working set now.
func (s *Stack) AgentUsage(t *testing.T) Usage {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()

	usage, err := containerUsage(ctx, s.Agent.GetContainerID())
	if err != nil {
		t.Fatalf("agent usage: %v", err)
	}

	return usage
}

// SampleAgentMemory samples the agent's memory until the returned function is called,
// which returns each figure's highest sample, so no peak is read at another's moment.
func (s *Stack) SampleAgentMemory(t *testing.T) func() Usage {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	id := s.Agent.GetContainerID()

	var (
		wg       sync.WaitGroup
		peak     Usage
		samples  int
		firstErr error
	)

	wg.Go(func() {
		ticker := time.NewTicker(memorySampleInterval)
		defer ticker.Stop()

		for {
			usage, err := containerUsage(ctx, id)

			switch {
			case err == nil:
				peak = peak.highest(usage)
				samples++
			case ctx.Err() == nil && firstErr == nil:
				firstErr = err
			}

			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})

	return func() Usage {
		cancel()
		wg.Wait()

		if samples == 0 {
			t.Fatalf("no memory sample of the agent: %v", firstErr)
		}

		return peak
	}
}

func (u Usage) highest(v Usage) Usage {
	return Usage{
		CPU: max(u.CPU, v.CPU), Memory: max(u.Memory, v.Memory),
		Anon: max(u.Anon, v.Anon), Sock: max(u.Sock, v.Sock),
	}
}

// PackagedMemoryLimit is the memory limit the sidecar ships with, from the Helm chart's
// values; the parity tests hold Kustomize and the webhook to the same sidecar.
func PackagedMemoryLimit(t *testing.T) int64 {
	t.Helper()

	data, err := os.ReadFile(RepoPath("deploy", "helm", "g0efilter", "values.yaml"))
	if err != nil {
		t.Fatalf("read the chart's values: %v", err)
	}

	var values struct {
		Resources struct {
			Limits struct {
				Memory string `yaml:"memory"`
			} `yaml:"limits"`
		} `yaml:"resources"`
	}

	err = yaml.Unmarshal(data, &values)
	if err != nil {
		t.Fatalf("parse the chart's values: %v", err)
	}

	mebibytes, err := strconv.ParseInt(strings.TrimSuffix(values.Resources.Limits.Memory, "Mi"), 10, 64)
	if err != nil || !strings.HasSuffix(values.Resources.Limits.Memory, "Mi") {
		t.Fatalf("%v: %q", errNoMemoryLimit, values.Resources.Limits.Memory)
	}

	return mebibytes << 20
}
