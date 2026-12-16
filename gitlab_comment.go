package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/skaldlab/muninn/internal/reporter"
)

const gitlabAPIDefault = "https://gitlab.com/api/v4"

// gitlabPRCommentPoster upserts Muninn's summary via the GitLab Merge Request Notes API.
type gitlabPRCommentPoster struct {
	client *http.Client
}

// ShouldPost reports whether this run is a GitLab CI merge request pipeline.
func (p *gitlabPRCommentPoster) ShouldPost() bool {
	return os.Getenv("CI_MERGE_REQUEST_IID") != ""
}

// Upsert creates or updates the Muninn MR note on GitLab.
func (p *gitlabPRCommentPoster) Upsert(ctx context.Context, body string) error {
	return postGitLabMRCommentHTTP(ctx, body, p.client)
}

// postGitLabMRCommentHTTP posts or updates the Muninn summary on a GitLab
// merge request. Missing MR identity or token yields a warning and a nil
// error so the scan itself never fails on comment delivery.
func postGitLabMRCommentHTTP(ctx context.Context, comment string, client *http.Client) error {
	if os.Getenv("CI_MERGE_REQUEST_IID") == "" {
		return nil
	}

	token, authHeader := gitlabAccessToken()
	if token == "" {
		fmt.Fprintln(os.Stderr, "muninn: warning: GITLAB_TOKEN/CI_JOB_TOKEN not set, skipping MR comment")
		return nil
	}

	projectID, mrIID, err := parseGitLabMRIdentity()
	if err != nil {
		fmt.Fprintf(os.Stderr, "muninn: warning: %v\n", err)
		return nil
	}

	if err := upsertGitLabMRNote(ctx, client, token, authHeader, projectID, mrIID, comment); err != nil {
		fmt.Fprintf(os.Stderr, "muninn: warning: failed to post GitLab MR comment: %v\n", err)
	}
	return nil
}

func gitlabAccessToken() (token, header string) {
	if t := os.Getenv("GITLAB_TOKEN"); t != "" {
		return t, "PRIVATE-TOKEN"
	}
	if t := os.Getenv("CI_JOB_TOKEN"); t != "" {
		return t, "JOB-TOKEN"
	}
	return "", ""
}

func parseGitLabMRIdentity() (projectID, mrIID string, err error) {
	projectID = os.Getenv("CI_PROJECT_ID")
	if projectID == "" {
		return "", "", fmt.Errorf("CI_PROJECT_ID is not set")
	}
	mrIID = os.Getenv("CI_MERGE_REQUEST_IID")
	if mrIID == "" {
		return "", "", fmt.Errorf("CI_MERGE_REQUEST_IID is not set")
	}
	if _, err := strconv.Atoi(mrIID); err != nil {
		return "", "", fmt.Errorf("CI_MERGE_REQUEST_IID %q is not a number", mrIID)
	}
	return projectID, mrIID, nil
}

func gitlabAPIBase() string {
	if base := strings.TrimRight(os.Getenv("CI_API_V4_URL"), "/"); base != "" {
		return base
	}
	return gitlabAPIDefault
}

type gitlabNote struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

func upsertGitLabMRNote(ctx context.Context, client *http.Client, token, authHeader, projectID, mrIID, body string) error {
	listURL := fmt.Sprintf("%s/projects/%s/merge_requests/%s/notes?per_page=100",
		gitlabAPIBase(), url.PathEscape(projectID), mrIID)

	existingID, err := findGitLabNoteID(ctx, client, token, authHeader, listURL)
	if err != nil {
		return err
	}

	payload, err := json.Marshal(map[string]string{"body": body})
	if err != nil {
		return fmt.Errorf("encoding note: %w", err)
	}

	if existingID != 0 {
		updateURL := fmt.Sprintf("%s/projects/%s/merge_requests/%s/notes/%d",
			gitlabAPIBase(), url.PathEscape(projectID), mrIID, existingID)
		return doGitLabJSON(ctx, client, http.MethodPut, updateURL, token, authHeader, payload)
	}

	createURL := fmt.Sprintf("%s/projects/%s/merge_requests/%s/notes",
		gitlabAPIBase(), url.PathEscape(projectID), mrIID)
	return doGitLabJSON(ctx, client, http.MethodPost, createURL, token, authHeader, payload)
}

func findGitLabNoteID(ctx context.Context, client *http.Client, token, authHeader, listURL string) (int64, error) {
	pageURL := listURL
	for page := 0; page < 20 && pageURL != ""; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			return 0, fmt.Errorf("creating list request: %w", err)
		}
		req.Header.Set(authHeader, token)
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return 0, fmt.Errorf("listing MR notes: %w", err)
		}
		data, readErr := io.ReadAll(resp.Body)
		next := resp.Header.Get("Link")
		resp.Body.Close()
		if readErr != nil {
			return 0, fmt.Errorf("reading note list: %w", readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return 0, fmt.Errorf("listing MR notes: status %d: %s", resp.StatusCode, truncateAPIError(string(data), 200))
		}

		var notes []gitlabNote
		if err := json.Unmarshal(data, &notes); err != nil {
			return 0, fmt.Errorf("decoding note list: %w", err)
		}
		for _, n := range notes {
			if strings.Contains(n.Body, reporter.CommentMarker) {
				return n.ID, nil
			}
		}
		pageURL = gitlabNextLink(next)
	}
	return 0, nil
}

func gitlabNextLink(linkHeader string) string {
	// Link: <url>; rel="next", <url>; rel="first"
	for _, part := range strings.Split(linkHeader, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		start := strings.Index(part, "<")
		end := strings.Index(part, ">")
		if start >= 0 && end > start {
			return part[start+1 : end]
		}
	}
	return ""
}

func doGitLabJSON(ctx context.Context, client *http.Client, method, reqURL, token, authHeader string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("creating %s request: %w", method, err)
	}
	req.Header.Set(authHeader, token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, reqURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("GitLab API status %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
