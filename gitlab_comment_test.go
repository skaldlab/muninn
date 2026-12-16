package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/skaldlab/muninn/internal/reporter"
)

func TestPostGitLabMRComment_SkipWithoutMR(t *testing.T) {
	os.Unsetenv("CI_MERGE_REQUEST_IID")
	t.Setenv("GITLAB_TOKEN", "token")
	if err := postGitLabMRCommentHTTP(context.Background(), "hello", http.DefaultClient); err != nil {
		t.Fatalf("postGitLabMRCommentHTTP() = %v, want nil", err)
	}
}

func TestPostGitLabMRComment_MissingToken(t *testing.T) {
	t.Setenv("CI_MERGE_REQUEST_IID", "12")
	t.Setenv("CI_PROJECT_ID", "99")
	os.Unsetenv("GITLAB_TOKEN")
	os.Unsetenv("CI_JOB_TOKEN")
	if err := postGitLabMRCommentHTTP(context.Background(), "hello", http.DefaultClient); err != nil {
		t.Fatalf("postGitLabMRCommentHTTP() = %v, want nil", err)
	}
}

func TestPostGitLabMRComment_Create(t *testing.T) {
	var gotMethod, gotPath, gotAuthHeader, gotAuthValue, gotBody string
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/notes"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost:
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotAuthHeader = "PRIVATE-TOKEN"
			gotAuthValue = r.Header.Get("PRIVATE-TOKEN")
			body, _ := io.ReadAll(r.Body)
			gotBody = string(body)
			w.WriteHeader(http.StatusCreated)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	t.Setenv("CI_MERGE_REQUEST_IID", "42")
	t.Setenv("CI_PROJECT_ID", "7")
	t.Setenv("GITLAB_TOKEN", "gl-token")
	os.Unsetenv("CI_JOB_TOKEN")
	t.Setenv("CI_API_V4_URL", srv.URL)

	body := reporter.CommentMarker + "\nscan results"
	if err := postGitLabMRCommentHTTP(context.Background(), body, srv.Client()); err != nil {
		t.Fatalf("postGitLabMRCommentHTTP() = %v", err)
	}
	if requests != 2 {
		t.Fatalf("requests = %d, want 2 (list then create)", requests)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotPath != "/projects/7/merge_requests/42/notes" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuthValue != "gl-token" {
		t.Errorf("%s = %q, want gl-token", gotAuthHeader, gotAuthValue)
	}
	if !strings.Contains(gotBody, "scan results") {
		t.Errorf("body = %q, want comment text", gotBody)
	}
}

func TestPostGitLabMRComment_UpdateByMarker(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/notes"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			payload := `[{"id":99,"body":"` + reporter.CommentMarker + `\nold"}]`
			_, _ = w.Write([]byte(payload))
		case r.Method == http.MethodPut:
			gotMethod = r.Method
			gotPath = r.URL.Path
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	t.Setenv("CI_MERGE_REQUEST_IID", "7")
	t.Setenv("CI_PROJECT_ID", "3")
	t.Setenv("GITLAB_TOKEN", "gl-token")
	t.Setenv("CI_API_V4_URL", srv.URL)

	if err := postGitLabMRCommentHTTP(context.Background(), "updated", srv.Client()); err != nil {
		t.Fatalf("postGitLabMRCommentHTTP() = %v", err)
	}
	if gotMethod != http.MethodPut {
		t.Errorf("method = %q, want PUT", gotMethod)
	}
	if gotPath != "/projects/3/merge_requests/7/notes/99" {
		t.Errorf("path = %q", gotPath)
	}
}

func TestPostGitLabMRComment_JobTokenHeader(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
			return
		}
		gotHeader = r.Header.Get("JOB-TOKEN")
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	t.Setenv("CI_MERGE_REQUEST_IID", "1")
	t.Setenv("CI_PROJECT_ID", "2")
	os.Unsetenv("GITLAB_TOKEN")
	t.Setenv("CI_JOB_TOKEN", "job-tok")
	t.Setenv("CI_API_V4_URL", srv.URL)

	if err := postGitLabMRCommentHTTP(context.Background(), "x", srv.Client()); err != nil {
		t.Fatalf("postGitLabMRCommentHTTP() = %v", err)
	}
	if gotHeader != "job-tok" {
		t.Errorf("JOB-TOKEN = %q, want job-tok", gotHeader)
	}
}

func TestIsGitLabCI(t *testing.T) {
	os.Unsetenv("GITLAB_CI")
	os.Unsetenv("CI_SERVER_NAME")
	if isGitLabCI() {
		t.Fatal("expected false with no env")
	}
	t.Setenv("GITLAB_CI", "true")
	if !isGitLabCI() {
		t.Fatal("expected true with GITLAB_CI")
	}
	os.Unsetenv("GITLAB_CI")
	t.Setenv("CI_SERVER_NAME", "GitLab")
	if !isGitLabCI() {
		t.Fatal("expected true with CI_SERVER_NAME=GitLab")
	}
}

func TestGitLabNextLink(t *testing.T) {
	link := `<https://gitlab.example/api/v4/projects/1/merge_requests/2/notes?page=2>; rel="next", <https://gitlab.example/api/v4/projects/1/merge_requests/2/notes?page=1>; rel="first"`
	got := gitlabNextLink(link)
	if !strings.Contains(got, "page=2") {
		t.Errorf("next = %q", got)
	}
	if gitlabNextLink("") != "" {
		t.Error("empty link should yield empty next")
	}
	if gitlabNextLink(`<https://x>; rel="prev"`) != "" {
		t.Error("non-next link should yield empty")
	}
}

func TestPostGitLabMRComment_APIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()

	t.Setenv("CI_MERGE_REQUEST_IID", "1")
	t.Setenv("CI_PROJECT_ID", "2")
	t.Setenv("GITLAB_TOKEN", "token")
	t.Setenv("CI_API_V4_URL", srv.URL)

	if err := postGitLabMRCommentHTTP(context.Background(), "hi", srv.Client()); err != nil {
		t.Fatalf("postGitLabMRCommentHTTP() = %v, want nil (warning only)", err)
	}
}

func TestGitLabAPIBase(t *testing.T) {
	os.Unsetenv("CI_API_V4_URL")
	if got := gitlabAPIBase(); got != gitlabAPIDefault {
		t.Errorf("gitlabAPIBase() = %q, want default", got)
	}
	t.Setenv("CI_API_V4_URL", "https://example.test/api/v4/")
	if got := gitlabAPIBase(); got != "https://example.test/api/v4" {
		t.Errorf("gitlabAPIBase() = %q, want trimmed override", got)
	}
}

func TestParseGitLabMRIdentity_Errors(t *testing.T) {
	os.Unsetenv("CI_PROJECT_ID")
	os.Unsetenv("CI_MERGE_REQUEST_IID")
	if _, _, err := parseGitLabMRIdentity(); err == nil {
		t.Fatal("expected error when project unset")
	}
	t.Setenv("CI_PROJECT_ID", "9")
	if _, _, err := parseGitLabMRIdentity(); err == nil {
		t.Fatal("expected error when MR iid unset")
	}
	t.Setenv("CI_MERGE_REQUEST_IID", "abc")
	if _, _, err := parseGitLabMRIdentity(); err == nil {
		t.Fatal("expected error when MR iid is not numeric")
	}
	t.Setenv("CI_MERGE_REQUEST_IID", "12")
	proj, iid, err := parseGitLabMRIdentity()
	if err != nil || proj != "9" || iid != "12" {
		t.Fatalf("got (%q,%q,%v)", proj, iid, err)
	}
}

func TestPostGitLabMRComment_BadIdentity(t *testing.T) {
	t.Setenv("CI_MERGE_REQUEST_IID", "1")
	t.Setenv("GITLAB_TOKEN", "tok")
	os.Unsetenv("CI_PROJECT_ID")
	if err := postGitLabMRCommentHTTP(context.Background(), "x", http.DefaultClient); err != nil {
		t.Fatalf("want nil (warning only), got %v", err)
	}
}

func TestPostGitLabMRComment_PaginatedListUpdate(t *testing.T) {
	var gotPath string
	page := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			page++
			w.Header().Set("Content-Type", "application/json")
			if page == 1 {
				next := "http://" + r.Host + "/page2"
				w.Header().Set("Link", `<`+next+`>; rel="next"`)
				_, _ = w.Write([]byte(`[{"id":1,"body":"other"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"id":55,"body":"` + reporter.CommentMarker + `\nold"}]`))
		case r.Method == http.MethodPut:
			gotPath = r.URL.Path
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	t.Setenv("CI_MERGE_REQUEST_IID", "3")
	t.Setenv("CI_PROJECT_ID", "8")
	t.Setenv("GITLAB_TOKEN", "tok")
	t.Setenv("CI_API_V4_URL", srv.URL)

	if err := postGitLabMRCommentHTTP(context.Background(), "updated", srv.Client()); err != nil {
		t.Fatalf("postGitLabMRCommentHTTP() = %v", err)
	}
	if gotPath != "/projects/8/merge_requests/3/notes/55" {
		t.Errorf("path = %q", gotPath)
	}
}

func TestGitLabAccessToken_PreferPAT(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "pat")
	t.Setenv("CI_JOB_TOKEN", "job")
	tok, hdr := gitlabAccessToken()
	if tok != "pat" || hdr != "PRIVATE-TOKEN" {
		t.Fatalf("got (%q,%q), want pat/PRIVATE-TOKEN", tok, hdr)
	}
}

func TestDoGitLabJSON_ErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("nope"))
	}))
	defer srv.Close()
	err := doGitLabJSON(context.Background(), srv.Client(), http.MethodPost, srv.URL, "t", "PRIVATE-TOKEN", []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want 403", err)
	}
}

func TestFindGitLabNoteID_ListError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("denied"))
	}))
	defer srv.Close()
	_, err := findGitLabNoteID(context.Background(), srv.Client(), "t", "PRIVATE-TOKEN", srv.URL)
	if err == nil {
		t.Fatal("expected list error")
	}
}

func TestFindGitLabNoteID_DecodeError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`not-json`))
	}))
	defer srv.Close()
	_, err := findGitLabNoteID(context.Background(), srv.Client(), "t", "PRIVATE-TOKEN", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "decoding") {
		t.Fatalf("err = %v, want decoding error", err)
	}
}

func TestFindGitLabNoteID_DoError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()
	_, err := findGitLabNoteID(context.Background(), srv.Client(), "t", "PRIVATE-TOKEN", srv.URL)
	if err == nil || !strings.Contains(err.Error(), "listing MR notes") {
		t.Fatalf("err = %v, want listing error", err)
	}
}

func TestFindGitLabNoteID_BadURL(t *testing.T) {
	_, err := findGitLabNoteID(context.Background(), http.DefaultClient, "t", "PRIVATE-TOKEN", "://bad")
	if err == nil {
		t.Fatal("expected creating list request error")
	}
}

func TestDoGitLabJSON_DoError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close()
	err := doGitLabJSON(context.Background(), srv.Client(), http.MethodPost, srv.URL, "t", "PRIVATE-TOKEN", []byte(`{}`))
	if err == nil {
		t.Fatal("expected transport error")
	}
}

func TestDoGitLabJSON_BadURL(t *testing.T) {
	err := doGitLabJSON(context.Background(), http.DefaultClient, http.MethodPost, "://bad", "t", "PRIVATE-TOKEN", []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "creating") {
		t.Fatalf("err = %v, want creating request error", err)
	}
}

func TestUpsertGitLabMRNote_CreateAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad create"))
	}))
	defer srv.Close()
	t.Setenv("CI_API_V4_URL", srv.URL)
	err := upsertGitLabMRNote(context.Background(), srv.Client(), "tok", "PRIVATE-TOKEN", "1", "2", "body")
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("err = %v, want 400", err)
	}
}

func TestGitLabPRCommentPoster_Upsert(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	t.Setenv("CI_MERGE_REQUEST_IID", "1")
	t.Setenv("CI_PROJECT_ID", "2")
	t.Setenv("GITLAB_TOKEN", "tok")
	t.Setenv("CI_API_V4_URL", srv.URL)
	p := &gitlabPRCommentPoster{client: srv.Client()}
	if err := p.Upsert(context.Background(), "note"); err != nil {
		t.Fatalf("Upsert() = %v", err)
	}
}
