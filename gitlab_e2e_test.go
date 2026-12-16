package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/skaldlab/muninn/internal/config"
	"github.com/skaldlab/muninn/internal/normalizer"
	"github.com/skaldlab/muninn/internal/reporter"
)

// TestGitLabPipelineE2E exercises the GitLab CI path: ApplyGitLabScannerDefaults,
// scan with format=comment,json, MR note upsert, and pipeline-check via a fake
// binary on PATH. Live GitLab is replaced by httptest + CI_API_V4_URL.
func TestGitLabPipelineE2E(t *testing.T) {
	var mu sync.Mutex
	var noteCreated bool
	var noteBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/notes"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/notes"):
			noteCreated = true
			noteBody = string(body)
			w.WriteHeader(http.StatusCreated)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	os.Unsetenv("GITHUB_EVENT_NAME")
	os.Unsetenv("BITBUCKET_PR_ID")
	os.Unsetenv("BITBUCKET_COMMIT")
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("CI_MERGE_REQUEST_IID", "99")
	t.Setenv("CI_PROJECT_ID", "42")
	t.Setenv("GITLAB_TOKEN", "gl-token")
	t.Setenv("CI_API_V4_URL", srv.URL)

	fixture, err := os.ReadFile("testdata/pipeline-check/sample.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	addFakePipelineCheckToPath(t, fixture, 1)

	dir := chdirTemp(t)
	writeGitLabCIStub(t, dir)
	writeMuninnConfigHostScannersOff(t, dir)

	cfg, err := config.Load(filepath.Join(dir, "muninn.yml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !isGitLabCI() {
		t.Fatal("isGitLabCI() = false, want true with GITLAB_CI set")
	}
	config.ApplyGitLabScannerDefaults(cfg)

	if cfg.Scanners["zizmor"].Enabled || cfg.Scanners["actionlint"].Enabled || cfg.Scanners["poutine"].Enabled {
		t.Fatal("GitHub Actions scanners should be disabled on GitLab")
	}
	if !cfg.Scanners["pipeline-check"].Enabled {
		t.Fatal("pipeline-check should be enabled on GitLab via defaults")
	}

	if err := scan(context.Background(), cfg, dir, "comment,json"); err != nil {
		t.Fatalf("scan() = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !noteCreated {
		t.Error("expected GitLab MR note create")
	}
	if !strings.Contains(noteBody, reporter.CommentMarker) && !strings.Contains(noteBody, "Muninn") {
		t.Errorf("note body missing Muninn marker/content: %q", noteBody)
	}

	data, err := os.ReadFile(localJSONPath)
	if err != nil {
		t.Fatalf("read muninn.json: %v", err)
	}
	var report struct {
		Findings []normalizer.Finding `json:"findings"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode muninn.json: %v", err)
	}
	var pcCount int
	for _, f := range report.Findings {
		if f.Tool == "pipeline-check" {
			pcCount++
		}
	}
	if pcCount == 0 {
		t.Fatalf("expected pipeline-check findings in muninn.json, got %d total findings", len(report.Findings))
	}
}

// TestRun_GitLabCIPath drives run() so ApplyGitLabScannerDefaults is invoked
// from production entrypoint code.
func TestRun_GitLabCIPath(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.Method+" "+r.URL.Path]++
		mu.Unlock()
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/notes") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	os.Unsetenv("GITHUB_EVENT_NAME")
	os.Unsetenv("BITBUCKET_PR_ID")
	os.Unsetenv("BITBUCKET_COMMIT")
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("CI_MERGE_REQUEST_IID", "7")
	t.Setenv("CI_PROJECT_ID", "3")
	t.Setenv("GITLAB_TOKEN", "token")
	t.Setenv("CI_API_V4_URL", srv.URL)

	fixture, err := os.ReadFile("testdata/pipeline-check/sample.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	addFakePipelineCheckToPath(t, fixture, 1)

	dir := chdirTemp(t)
	writeGitLabCIStub(t, dir)
	writeMuninnConfigHostScannersOff(t, dir)
	setArgs(t, "--config", filepath.Join(dir, "muninn.yml"), "--target", dir, "--output", "comment,json", "--fail-on", "critical")

	if code := run(); code != 0 {
		t.Fatalf("run() exit = %d, want 0", code)
	}

	mu.Lock()
	defer mu.Unlock()
	var sawNote bool
	for path := range hits {
		if strings.Contains(path, "/notes") && strings.HasPrefix(path, "POST ") {
			sawNote = true
		}
	}
	if !sawNote {
		t.Errorf("run() did not POST an MR note; hits=%v", hits)
	}

	data, err := os.ReadFile(localJSONPath)
	if err != nil {
		t.Fatalf("read muninn.json: %v", err)
	}
	var report struct {
		Findings []normalizer.Finding `json:"findings"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode muninn.json: %v", err)
	}
	var pcCount int
	for _, f := range report.Findings {
		if f.Tool == "pipeline-check" {
			pcCount++
		}
	}
	if pcCount == 0 {
		t.Fatalf("run() should auto-enable pipeline-check; got %d pipeline-check findings (%d total)", pcCount, len(report.Findings))
	}
}

func writeGitLabCIStub(t *testing.T, dir string) {
	t.Helper()
	path := filepath.Join(dir, ".gitlab-ci.yml")
	content := "stages: [test]\ntest:\n  script:\n    - echo hi\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}
