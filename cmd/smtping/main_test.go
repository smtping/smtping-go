package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	smtping "github.com/smtping/smtping-go"
)

func ptr[T any](v T) *T { return &v }

func TestJobsOptions(t *testing.T) {
	o, paused, err := jobsOptions(&args{status: "Running", page: "2", size: "50"})
	if err != nil || paused || o.Status != "running" || o.Page != 2 || o.PageSize != 50 {
		t.Fatalf("got %+v %v %v", o, paused, err)
	}
	o, paused, err = jobsOptions(&args{status: "paused"})
	if err != nil || !paused || o.Status != "preparing" {
		t.Fatalf("paused: got %+v %v %v", o, paused, err)
	}
	if o, _, err = jobsOptions(&args{status: "queued"}); err != nil || o.Status != "queued" {
		t.Fatalf("queued alias: %+v %v", o, err)
	}
	for _, a := range []*args{{status: "done"}, {page: "0"}, {page: "x"}, {size: "101"}, {size: "0"}} {
		if _, _, err := jobsOptions(a); err == nil {
			t.Errorf("%+v: expected an error", a)
		}
	}
	if o, _, err = jobsOptions(&args{}); err != nil || o.Status != "" || o.Page != 0 || o.PageSize != 0 {
		t.Fatalf("defaults: %+v %v", o, err)
	}
}

func TestOnlyPaused(t *testing.T) {
	got := onlyPaused([]smtping.BulkJob{{JobID: "a", Status: "Preparing"}, {JobID: "b", Status: "Paused"}})
	if len(got) != 1 || got[0].JobID != "b" {
		t.Fatalf("got %+v", got)
	}
}

func TestPrintJobs(t *testing.T) {
	created := time.Date(2026, 12, 10, 9, 30, 0, 0, time.Local)
	var b bytes.Buffer
	printJobs(&b, []smtping.BulkJob{
		{JobID: "j1", Status: "Processing", Source: "api", TotalEmails: 1000, ProcessedEmails: 400, RemainingEmails: ptr(600), CreatedAt: &created},
		{JobID: "j2", Status: "Preparing", FileName: ptr("leads.csv"), Source: "dashboard"},
		{JobID: "j3", Status: "Failed", Source: "api", Cancelled: true, TotalEmails: 10, ProcessedEmails: 4},
	})
	out := b.String()
	for _, want := range []string{"JOB", "SOURCE", "STATUS", "VERIFIED", "CREATED", "400 / 1000, 600 left", "2026-12-10 09:30",
		"leads.csv", "0 / ?", "Failed (cancelled)", "4 / 10"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	b.Reset()
	printJobs(&b, nil)
	if strings.TrimSpace(b.String()) != "No bulk job." {
		t.Fatalf("empty: %q", b.String())
	}
}

func TestCancelError(t *testing.T) {
	cases := map[string]error{
		"Only a team admin can cancel this list.":                    &smtping.Error{Kind: smtping.ErrAPI, StatusCode: 403, Body: `{"code":"team_role_forbidden"}`, Message: "x"},
		"This job has already finished: there is nothing to cancel.": &smtping.Error{Kind: smtping.ErrAPI, StatusCode: 409, Body: `{"code":"already_finished"}`, Message: "x"},
		"No bulk job with this id on your account.":                  &smtping.Error{Kind: smtping.ErrAPI, StatusCode: 404, Message: "x"},
	}
	for want, err := range cases {
		if got := cancelError(err); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestCancelExitOfTeamRefusalIsNotAnAuthError(t *testing.T) {
	team := &smtping.Error{Kind: smtping.ErrAuthentication, StatusCode: 403, Body: `{"code":"team_role_forbidden"}`, Message: "x"}
	if got := cancelExit(team); got != exitError {
		t.Fatalf("team refusal exit %d", got)
	}
	bad := &smtping.Error{Kind: smtping.ErrAuthentication, StatusCode: 401, Message: "x"}
	if got := cancelExit(bad); got != exitAuth {
		t.Fatalf("invalid key exit %d", got)
	}
}

func TestCancelNoticeSaysWhatIsCharged(t *testing.T) {
	for _, w := range []string{"delivered and charged", "not charged"} {
		if !strings.Contains(cancelNotice, w) {
			t.Errorf("notice misses %q", w)
		}
	}
}

func TestCommandsInHelpAndCompletion(t *testing.T) {
	for _, c := range []string{"jobs", "cancel"} {
		found := false
		for _, k := range commands {
			found = found || k == c
		}
		if !found || !strings.Contains(help, "smtping "+c+" ") {
			t.Errorf("%s missing from commands or help", c)
		}
	}
	if !strings.Contains(help, "--page-size") || !strings.Contains(help, "--status") {
		t.Error("help misses the jobs options")
	}
}

// capture runs fn with stdout redirected and returns what it printed.
func capture(t *testing.T, fn func() int) (string, int) {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	code := fn()
	w.Close()
	os.Stdout = old
	var b bytes.Buffer
	_, _ = b.ReadFrom(r)
	return b.String(), code
}

func api(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Setenv("SMTPING_BASE_URL", srv.URL)
	t.Setenv("SMTPING_API_KEY", "sk_test_cli_0000000000")
}

func TestRunJobs(t *testing.T) {
	var query string
	api(t, func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Path + "?" + r.URL.RawQuery
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"page":1,"pageSize":20,"totalCount":2,"totalPages":1,"items":[
			{"jobId":"j1","status":"Paused","source":"api","totalEmails":10,"processedEmails":3,"remainingEmails":7},
			{"jobId":"j2","status":"Preparing","source":"api","totalEmails":5,"processedEmails":0,"remainingEmails":5}]}`))
	})
	out, code := capture(t, func() int {
		return run(context.Background(), &args{pos: []string{"jobs"}, status: "paused", format: "table"})
	})
	if code != exitOK || !strings.Contains(query, "status=preparing") {
		t.Fatalf("code %d, query %s", code, query)
	}
	if !strings.Contains(out, "j1") || strings.Contains(out, "j2") || !strings.Contains(out, "3 / 10, 7 left") {
		t.Fatalf("paused filter output:\n%s", out)
	}
}

func TestRunCancel(t *testing.T) {
	var method, path string
	api(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"jobId":"j1","status":"Processing","cancelled":true,"message":"Cancelling."}`))
	})
	out, code := capture(t, func() int {
		return run(context.Background(), &args{pos: []string{"cancel", "j1"}, yes: true, format: "json"})
	})
	if code != exitOK || method != http.MethodPost || !strings.HasSuffix(path, "/verify/bulk/j1/cancel") {
		t.Fatalf("code %d, %s %s", code, method, path)
	}
	if !strings.Contains(out, `"cancelled": true`) {
		t.Fatalf("output: %s", out)
	}
}
