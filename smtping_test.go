package smtping

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBandFor(t *testing.T) {
	cases := map[string]Band{"valid": BandSafe, "alias": BandSafe, "spamtrap": BandAvoid, "catch_all": BandJudgement, "risky": BandJudgement, "a_future_status": BandJudgement, "": BandJudgement}
	for status, want := range cases {
		if got := BandFor(status); got != want {
			t.Errorf("BandFor(%q) = %q, want %q", status, got, want)
		}
	}
}

func TestServerBandWins(t *testing.T) {
	cases := []struct {
		json string
		want Band
	}{
		{`{"status":"valid","band":"judgement"}`, BandJudgement},
		{`{"status":"valid"}`, BandSafe},
		{`{"status":"valid","band":"other"}`, BandSafe},
		{`{"status":"no_reply"}`, BandAvoid},
		{`{"status":"risky_legacy"}`, BandJudgement},
		{`{"status":"risky"}`, BandJudgement},
		{`{"status":"risky","band":"judgement"}`, BandJudgement},
		{`{"status":"valid_catchall"}`, BandSafe}, // retired, still in old lists
		{`{"status":"valid_catchall","band":"safe"}`, BandSafe},
		{`{"status":"valid_catchall","band":"judgement"}`, BandJudgement},
	}
	for _, c := range cases {
		var r VerifyResult
		if err := json.Unmarshal([]byte(c.json), &r); err != nil || r.Band() != c.want {
			t.Errorf("%s: band %q, want %q (%v)", c.json, r.Band(), c.want, err)
		}
	}
}

func TestCatchAllFacts(t *testing.T) {
	var r VerifyResult
	if err := json.Unmarshal([]byte(`{"status":"valid","catchAllDomain":"yes","catchAllResolved":true}`), &r); err != nil ||
		r.CatchAllDomain != "yes" || r.CatchAllResolved == nil || !*r.CatchAllResolved {
		t.Fatalf("facts = %+v (%v)", r, err)
	}
	// Absent or null: not known, and never written back as false or 0.
	for _, s := range []string{`{"status":"valid"}`, `{"status":"valid","catchAllDomain":null,"catchAllResolved":null}`} {
		var old VerifyResult
		if err := json.Unmarshal([]byte(s), &old); err != nil || old.CatchAllDomain != "" || old.CatchAllResolved != nil {
			t.Errorf("%s: %+v (%v)", s, old, err)
		}
		if out, _ := json.Marshal(old); strings.Contains(string(out), "catchAll") {
			t.Errorf("%s written as %s", s, out)
		}
	}
	var s BulkSummary
	if err := json.Unmarshal([]byte(`{"valid":300,"catchAllResolvedValid":168,"catchAllResolvedInvalid":0}`), &s); err != nil ||
		s.CatchAllResolvedValid == nil || *s.CatchAllResolvedValid != 168 || s.CatchAllResolvedInvalid == nil || *s.CatchAllResolvedInvalid != 0 {
		t.Fatalf("summary = %+v (%v)", s, err)
	}
	s = BulkSummary{}
	if err := json.Unmarshal([]byte(`{"valid":300}`), &s); err != nil || s.CatchAllResolvedValid != nil || s.CatchAllResolvedInvalid != nil {
		t.Fatalf("old summary = %+v (%v)", s, err)
	}
}

func TestNormalize(t *testing.T) {
	got := normalize([]string{" A@Example.com ", "a@example.com", "bad", ""}, true)
	if len(got) != 1 || got[0] != "a@example.com" {
		t.Fatalf("normalize = %v", got)
	}
}

func TestVerifyAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "sk_test" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"bad key"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"email":"a@example.com","status":"valid"}`))
	}))
	defer srv.Close()
	ctx := context.Background()

	c, err := New(WithAPIKey("sk_test"), WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Verify(ctx, "a@example.com")
	if err != nil || r.Band() != BandSafe {
		t.Fatalf("Verify = %+v, %v", r, err)
	}

	bad, _ := New(WithAPIKey("nope"), WithBaseURL(srv.URL))
	if _, err := bad.Verify(ctx, "a@example.com"); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("want ErrAuthentication, got %v", err)
	}
	if _, err := c.Check(ctx, "nope", "a@example.com"); !errors.Is(err, ErrValidation) {
		t.Fatalf("want ErrValidation, got %v", err)
	}
}

type captured struct {
	path string
	body map[string]string
	n    int
}

func recordServer(t *testing.T, resp string) (*Client, *captured) {
	t.Helper()
	got := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.n++
		got.path = r.URL.Path
		got.body = nil
		_ = json.NewDecoder(r.Body).Decode(&got.body)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(resp))
	}))
	t.Cleanup(srv.Close)
	c, err := New(WithAPIKey("sk_test"), WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	return c, got
}

func TestVerifyOffline(t *testing.T) {
	c, got := recordServer(t, `{"email":"a@example.com","domain":"example.com","status":"reject","reasons":["spamtrap","role"],"source":"lists","verifiedAt":null,"creditsCharged":1,"remainingCredits":41}`)
	ctx := context.Background()
	r, err := c.VerifyOffline(ctx, "  a@example.com ")
	if err != nil {
		t.Fatal(err)
	}
	if got.path != "/verify/offline" || got.body["email"] != "a@example.com" || len(got.body) != 1 {
		t.Fatalf("request = %s %v", got.path, got.body)
	}
	if r.Email != "a@example.com" || r.Domain != "example.com" || r.Status != "reject" ||
		len(r.Reasons) != 2 || r.Reasons[0] != "spamtrap" || r.Reasons[1] != "role" ||
		r.Source == nil || *r.Source != "lists" || r.VerifiedAt != nil ||
		r.CreditsCharged != 1 || r.RemainingCredits != 41 {
		t.Fatalf("result = %+v", r)
	}

	if _, err := c.VerifyOffline(ctx, "   "); !errors.Is(err, ErrValidation) {
		t.Fatalf("want ErrValidation, got %v", err)
	}
	if got.n != 1 {
		t.Fatalf("empty email made an HTTP call (%d calls)", got.n)
	}
}

func TestVerifyOfflineHistoryAndUnknown(t *testing.T) {
	c, _ := recordServer(t, `{"email":"b@example.com","domain":"example.com","status":"valid","reasons":[],"source":"history","verifiedAt":"2026-11-30T08:15:00Z","creditsCharged":1,"remainingCredits":40}`)
	r, err := c.VerifyOffline(context.Background(), "b@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "valid" || len(r.Reasons) != 0 || r.Source == nil || *r.Source != "history" ||
		r.VerifiedAt == nil || !r.VerifiedAt.Equal(time.Date(2026, 11, 30, 8, 15, 0, 0, time.UTC)) {
		t.Fatalf("result = %+v", r)
	}

	c2, _ := recordServer(t, `{"email":"c@example.com","domain":"example.com","status":"unknown","reasons":[],"source":null,"verifiedAt":null,"creditsCharged":0,"remainingCredits":40}`)
	r2, err := c2.VerifyOffline(context.Background(), "c@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Status != "unknown" || r2.Source != nil || r2.VerifiedAt != nil || r2.CreditsCharged != 0 {
		t.Fatalf("result = %+v", r2)
	}
}

func TestCheckCatchall(t *testing.T) {
	c, got := recordServer(t, `{"domain":"example.com","check":"catchall","result":"catchall","matched":true,"source":"smtp-probe","checkedAt":"2026-12-01T10:00:00Z","creditsCharged":1,"remainingCredits":9}`)
	ctx := context.Background()

	r, err := c.CheckCatchall(ctx, " example.com ")
	if err != nil {
		t.Fatal(err)
	}
	if got.path != "/checks/catchall" || got.body["domain"] != "example.com" || len(got.body) != 1 {
		t.Fatalf("domain request = %s %v", got.path, got.body)
	}
	if r.Domain != "example.com" || r.Check != "catchall" || r.Result != "catchall" || !r.Matched ||
		r.Source == nil || *r.Source != "smtp-probe" || r.CheckedAt == nil ||
		!r.CheckedAt.Equal(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)) ||
		r.CreditsCharged != 1 || r.RemainingCredits != 9 {
		t.Fatalf("result = %+v", r)
	}

	if _, err := c.CheckCatchall(ctx, "x@example.com"); err != nil {
		t.Fatal(err)
	}
	if got.path != "/checks/catchall" || got.body["email"] != "x@example.com" || len(got.body) != 1 {
		t.Fatalf("email request = %s %v", got.path, got.body)
	}

	if _, err := c.CheckCatchall(ctx, " "); !errors.Is(err, ErrValidation) {
		t.Fatalf("want ErrValidation, got %v", err)
	}
	if got.n != 2 {
		t.Fatalf("empty input made an HTTP call (%d calls)", got.n)
	}
}

func TestCheckCatchallNullCheckedAt(t *testing.T) {
	c, _ := recordServer(t, `{"domain":"example.org","check":"catchall","result":"unknown","matched":false,"source":"cache","checkedAt":null,"creditsCharged":0,"remainingCredits":9}`)
	r, err := c.CheckCatchall(context.Background(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	if r.Result != "unknown" || r.Matched || r.CheckedAt != nil || r.Source == nil || *r.Source != "cache" || r.CreditsCharged != 0 {
		t.Fatalf("result = %+v", r)
	}
}

func queryServer(t *testing.T, resp string) (*Client, *captured, *string) {
	t.Helper()
	got := &captured{}
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.n++
		got.path = r.URL.Path
		query = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(resp))
	}))
	t.Cleanup(srv.Close)
	c, err := New(WithAPIKey("sk_test"), WithBaseURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	return c, got, &query
}

const bulkListBody = `{"page":1,"pageSize":20,"totalCount":2,"totalPages":1,"items":[
 {"jobId":"j1","status":"Processing","progress":40,"processedEmails":400,"totalEmails":1000,"remainingEmails":600,
  "queuePosition":null,"source":"mcp","fileName":null,"createdAt":"2026-12-10T09:00:00Z","startedAt":"2026-12-10T09:00:05Z",
  "finishedAt":null,"errorMessage":null},
 {"jobId":"j2","status":"Preparing","progress":0,"processedEmails":0,"totalEmails":null,"remainingEmails":null,
  "queuePosition":2,"source":"dashboard","fileName":"leads.csv","createdAt":"2026-12-10T08:00:00Z","startedAt":null,
  "finishedAt":null,"errorMessage":null}]}`

func TestListBulkJobsDefaults(t *testing.T) {
	c, got, q := queryServer(t, bulkListBody)
	r, err := c.ListBulkJobs(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.path != "/verify/bulk" || *q != "page=1&pageSize=20" {
		t.Fatalf("request = %s?%s", got.path, *q)
	}
	if r.Page != 1 || r.PageSize != 20 || r.TotalCount != 2 || r.TotalPages != 1 || len(r.Items) != 2 {
		t.Fatalf("page = %+v", r)
	}
	a, b := r.Items[0], r.Items[1]
	if a.JobID != "j1" || a.Status != "Processing" || a.Progress != 40 || a.ProcessedEmails != 400 || a.TotalEmails != 1000 ||
		a.RemainingEmails == nil || *a.RemainingEmails != 600 || a.QueuePosition != nil || a.Source != "mcp" ||
		a.FileName != nil || a.Summary != nil || a.FinishedAt != nil ||
		a.StartedAt == nil || !a.StartedAt.Equal(time.Date(2026, 12, 10, 9, 0, 5, 0, time.UTC)) {
		t.Fatalf("item 0 = %+v", a)
	}
	if b.TotalEmails != 0 || b.RemainingEmails != nil || b.QueuePosition == nil || *b.QueuePosition != 2 ||
		b.Source != "dashboard" || b.FileName == nil || *b.FileName != "leads.csv" || b.StartedAt != nil {
		t.Fatalf("item 1 = %+v", b)
	}
}

func TestListBulkJobsOptions(t *testing.T) {
	c, got, q := queryServer(t, bulkListBody)
	ctx := context.Background()
	if _, err := c.ListBulkJobs(ctx, &ListBulkJobsOptions{Status: BulkJobsRunning, Page: 2, PageSize: 50}); err != nil {
		t.Fatal(err)
	}
	if got.path != "/verify/bulk" || *q != "page=2&pageSize=50&status=running" {
		t.Fatalf("request = %s?%s", got.path, *q)
	}
	if _, err := c.Bulk.List(ctx, &ListBulkJobsOptions{Status: "Queued"}); err != nil {
		t.Fatal(err)
	}
	if *q != "page=1&pageSize=20&status=queued" {
		t.Fatalf("Bulk.List query = %s", *q)
	}
	for _, st := range []BulkJobStatus{BulkJobsPreparing, BulkJobsQueued} {
		if _, err := c.ListBulkJobs(ctx, &ListBulkJobsOptions{Status: st}); err != nil {
			t.Fatal(err)
		}
		if *q != "page=1&pageSize=20&status=preparing" {
			t.Fatalf("%s query = %s", st, *q)
		}
	}
	for _, o := range []ListBulkJobsOptions{{Status: "done"}, {Status: "Processing"}, {Page: -1}, {PageSize: 101}, {PageSize: -5}} {
		if _, err := c.ListBulkJobs(ctx, &o); !errors.Is(err, ErrValidation) {
			t.Fatalf("%+v: want ErrValidation, got %v", o, err)
		}
	}
	if got.n != 4 {
		t.Fatalf("bad options made an HTTP call (%d calls)", got.n)
	}
}

func TestBulkGetLiveProgress(t *testing.T) {
	c, got, _ := queryServer(t, `{"jobId":"j1","status":"Processing","progress":40,"processedEmails":400,"totalEmails":1000,
 "remainingEmails":600,"queuePosition":null,"source":"api","fileName":null,
 "summary":{"valid":300,"invalid":50,"risky":50,"unknown":0,"avoid":50,"safe":300,"judgement":50,
  "riskyBreakdown":{"spamtrap":0,"catchall":40,"riskyVerdict":10}},
 "createdAt":"2026-12-10T09:00:00Z","startedAt":"2026-12-10T09:00:05Z","finishedAt":null,"errorMessage":null}`)
	j, err := c.Bulk.Get(context.Background(), "j1")
	if err != nil {
		t.Fatal(err)
	}
	if got.path != "/verify/bulk/j1" {
		t.Fatalf("path = %s", got.path)
	}
	if j.TotalEmails != 1000 || j.RemainingEmails == nil || *j.RemainingEmails != 600 || j.Source != "api" ||
		j.Summary == nil || j.Summary.Valid != 300 || j.Summary.Judgement != 50 || j.Summary.RiskyBreakdown["catchall"] != 40 ||
		j.Summary.Risky != 50 || j.Summary.RiskyBreakdown["riskyVerdict"] != 10 ||
		j.StartedAt == nil || j.FinishedAt != nil {
		t.Fatalf("job = %+v", j)
	}
}

func cancelServer(t *testing.T, status int, resp string) (*Client, *captured, *string) {
	t.Helper()
	got := &captured{}
	var method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.n++
		got.path = r.URL.Path
		method = r.Method
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(resp))
	}))
	t.Cleanup(srv.Close)
	c, err := New(WithAPIKey("sk_test"), WithBaseURL(srv.URL), WithMaxRetries(0))
	if err != nil {
		t.Fatal(err)
	}
	return c, got, &method
}

func TestCancelBulkJob(t *testing.T) {
	c, got, m := cancelServer(t, http.StatusAccepted,
		`{"jobId":"j1","status":"Failed","cancelled":true,"message":"Cancelled before any check. No credits were charged."}`)
	r, err := c.CancelBulkJob(context.Background(), "j1")
	if err != nil {
		t.Fatal(err)
	}
	if *m != http.MethodPost || got.path != "/verify/bulk/j1/cancel" {
		t.Fatalf("request = %s %s", *m, got.path)
	}
	if r.JobID != "j1" || r.Status != "Failed" || !r.Cancelled || r.Message == "" {
		t.Fatalf("result = %+v", r)
	}
	if _, err := c.Bulk.Cancel(context.Background(), "j1"); err != nil || got.n != 2 {
		t.Fatalf("Bulk.Cancel: %v (%d calls)", err, got.n)
	}
	if _, err := c.CancelBulkJob(context.Background(), " "); !errors.Is(err, ErrValidation) || got.n != 2 {
		t.Fatalf("empty id: want ErrValidation without HTTP, got %v (%d calls)", err, got.n)
	}
}

func TestCancelBulkJobAlreadyFinished(t *testing.T) {
	c, _, _ := cancelServer(t, http.StatusConflict,
		`{"code":"already_finished","error":"This job has already finished.","status":"Succeeded"}`)
	_, err := c.CancelBulkJob(context.Background(), "j1")
	var e *Error
	if !errors.As(err, &e) || e.StatusCode != 409 || !errors.Is(err, ErrAPI) ||
		e.Message != "This job has already finished." || !strings.Contains(e.Body, "already_finished") {
		t.Fatalf("err = %#v", err)
	}
}

func TestBulkJobCancelledField(t *testing.T) {
	c, _, _ := queryServer(t, `{"page":1,"pageSize":20,"totalCount":2,"totalPages":1,"items":[
 {"jobId":"a","status":"Succeeded","cancelled":true},{"jobId":"b","status":"Succeeded"}]}`)
	r, err := c.ListBulkJobs(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Items[0].Cancelled || r.Items[1].Cancelled {
		t.Fatalf("items = %+v", r.Items)
	}
	c, _, _ = queryServer(t, `{"jobId":"j1","status":"Processing","cancelled":true}`)
	j, err := c.Bulk.Get(context.Background(), "j1")
	if err != nil || !j.Cancelled {
		t.Fatalf("job = %+v, err = %v", j, err)
	}
}
