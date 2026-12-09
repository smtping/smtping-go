package smtping

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBandFor(t *testing.T) {
	cases := map[string]Band{"valid": BandSafe, "alias": BandSafe, "spamtrap": BandAvoid, "catch_all": BandJudgement, "": BandJudgement}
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
		{`{"status":"valid_catchall"}`, BandSafe},
	}
	for _, c := range cases {
		var r VerifyResult
		if err := json.Unmarshal([]byte(c.json), &r); err != nil || r.Band() != c.want {
			t.Errorf("%s: band %q, want %q (%v)", c.json, r.Band(), c.want, err)
		}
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
