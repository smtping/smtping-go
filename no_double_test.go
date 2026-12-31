package smtping

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A list is created, and a check charged, once at most: the fake API counts what it receives.
func TestNothingIsSentTwiceAfterALostAnswer(t *testing.T) {
	code := func(n int) http.HandlerFunc { return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(n) } }
	cut := func(w http.ResponseWriter, _ *http.Request) {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	}
	silent := func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(4 * time.Second):
		}
	}
	ctx := context.Background()
	create := func(c *Client) error { _, err := c.Bulk.Create(ctx, []string{"ann@example.com"}); return err }
	verify := func(c *Client) error { _, err := c.Verify(ctx, "ann@example.com"); return err }
	read := func(c *Client) error { _, err := c.Credits(ctx); return err }
	cases := []struct {
		name string
		how  http.HandlerFunc
		call func(*Client) error
		want int32
	}{
		{"cut list", cut, create, 1}, {"cut check", cut, verify, 1}, {"cut read", cut, read, 2},
		{"silent list", silent, create, 1}, {"silent check", silent, verify, 1}, {"silent read", silent, read, 2},
		{"500 list", code(500), create, 1}, {"502 list", code(502), create, 1}, {"504 check", code(504), verify, 1}, {"500 read", code(500), read, 2},
		{"429 list", code(429), create, 2}, {"503 list", code(503), create, 2},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); c.how(w, r) }))
			defer srv.Close()
			api, err := New(WithAPIKey("sk_test"), WithBaseURL(srv.URL), WithMaxRetries(1))
			if err != nil {
				t.Fatal(err)
			}
			api.Timeout = 2 * time.Second
			if err := c.call(api); err == nil {
				t.Fatal("expected an error")
			}
			if got := calls.Load(); got != c.want {
				t.Fatalf("received %d times, want %d", got, c.want)
			}
		})
	}
}
