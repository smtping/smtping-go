package smtping

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type BulkJob struct {
	JobID           string `json:"jobId"`
	Status          string `json:"status"`          // Preparing, Paused, Processing, Succeeded or Failed
	Progress        int    `json:"progress"`        // 0 to 100
	TotalEmails     int    `json:"totalEmails"`     // distinct addresses; 0 when the API does not know it (older jobs)
	ProcessedEmails int    `json:"processedEmails"` // addresses with a verdict so far
	RemainingEmails *int   `json:"remainingEmails"` // TotalEmails - ProcessedEmails, 0 once Succeeded; nil for older jobs
	QueuePosition   *int   `json:"queuePosition"`   // 1 = next to start; set only while Preparing
	Cancelled       bool   `json:"cancelled"`       // true once a cancel took effect (stopping, or ended on it); false when absent
	// Source is where the job came from: dashboard, api, mcp, n8n, apify, mailwizz, mautic, zapier, whmcs (open list).
	Source       string       `json:"source,omitempty"`
	FileName     *string      `json:"fileName"`          // uploaded file name for dashboard jobs, nil for API jobs
	Summary      *BulkSummary `json:"summary,omitempty"` // Bulk.Get only: counts so far while Processing, final once Succeeded
	CreatedAt    *time.Time   `json:"createdAt,omitempty"`
	StartedAt    *time.Time   `json:"startedAt"`
	FinishedAt   *time.Time   `json:"finishedAt"`
	ErrorMessage string       `json:"errorMessage,omitempty"`
}

// BulkSummary holds the verdict counts of a job. While the job is processing they are the counts so far.
// Risky is the total of every address that is not valid, invalid or unknown. The "risky" status alone is
// RiskyBreakdown["riskyVerdict"], already part of that total.
type BulkSummary struct {
	Valid          int64            `json:"valid"`
	Invalid        int64            `json:"invalid"`
	Risky          int64            `json:"risky"`
	Unknown        int64            `json:"unknown"`
	Safe           int64            `json:"safe"`
	Avoid          int64            `json:"avoid"`
	Judgement      int64            `json:"judgement"`
	RiskyBreakdown map[string]int64 `json:"riskyBreakdown,omitempty"` // spamtrap, catchall, disposable, riskyLegacy, riskyVerdict, ...

	// Addresses on catch-all domains that still got a clear verdict. Already part of Valid and Invalid.
	// Nil when not known (old job, or still running).
	CatchAllResolvedValid   *int64 `json:"catchAllResolvedValid,omitempty"`
	CatchAllResolvedInvalid *int64 `json:"catchAllResolvedInvalid,omitempty"`
}

// BulkJobStatus filters Client.ListBulkJobs. The zero value lists every job.
type BulkJobStatus string

const (
	BulkJobsRunning   BulkJobStatus = "running"
	BulkJobsPreparing BulkJobStatus = "preparing" // waiting to start
	BulkJobsSucceeded BulkJobStatus = "succeeded"
	BulkJobsFailed    BulkJobStatus = "failed"

	// Deprecated: use BulkJobsPreparing. Same meaning; it sends "preparing".
	BulkJobsQueued = BulkJobsPreparing
)

// bulkJobsQueuedAlias is the old filter value "queued", still accepted and sent as is (the server reads it as
// "preparing").
const bulkJobsQueuedAlias BulkJobStatus = "queued"

// ListBulkJobsOptions are the filters of Client.ListBulkJobs. A nil value means all jobs, first page, 20 per page.
type ListBulkJobsOptions struct {
	Status   BulkJobStatus // empty: every status
	Page     int           // from 1, default 1
	PageSize int           // 1 to 100, default 20
}

// BulkJobList is one page of the account's bulk jobs, newest first. Items have no Summary.
type BulkJobList struct {
	Page       int       `json:"page"`
	PageSize   int       `json:"pageSize"`
	TotalCount int       `json:"totalCount"`
	TotalPages int       `json:"totalPages"`
	Items      []BulkJob `json:"items"`
}

// BulkCancelResult is the answer of Client.CancelBulkJob.
type BulkCancelResult struct {
	JobID     string `json:"jobId"`
	Status    string `json:"status"`    // Failed for a job that never started; Preparing or Processing while it stops
	Cancelled bool   `json:"cancelled"` // true once the cancel is accepted
	Message   string `json:"message"`
}

type WaitOptions struct {
	Timeout    time.Duration // maximum wait, default 30 minutes
	Interval   time.Duration // first poll interval, grows to 30 seconds, default 5 seconds
	OnProgress func(*BulkJob)
}

// BulkService submits lists, polls jobs and fetches results.
type BulkService struct{ c *Client }

// Create submits up to 100,000 addresses. Duplicates and malformed addresses are removed first.
func (b *BulkService) Create(ctx context.Context, emails []string) (*BulkJob, error) {
	list := normalize(emails, true)
	if len(list) == 0 {
		return nil, validation("no valid email address in the list")
	}
	if len(list) > BulkMax {
		return nil, validation(fmt.Sprintf("a bulk job accepts up to %d addresses", BulkMax))
	}
	var job BulkJob
	if err := b.c.Request(ctx, http.MethodPost, "/verify/bulk", map[string][]string{"emails": list}, &job); err != nil {
		return nil, err
	}
	if job.TotalEmails == 0 {
		job.TotalEmails = len(list)
	}
	return &job, nil
}

// ListBulkJobs lists the account's bulk jobs from every source (dashboard, API, integrations), newest first.
func (c *Client) ListBulkJobs(ctx context.Context, opts *ListBulkJobsOptions) (*BulkJobList, error) {
	var o ListBulkJobsOptions
	if opts != nil {
		o = *opts
	}
	q := url.Values{}
	if o.Status != "" {
		st := BulkJobStatus(strings.ToLower(strings.TrimSpace(string(o.Status))))
		switch st {
		case BulkJobsRunning, BulkJobsPreparing, bulkJobsQueuedAlias, BulkJobsSucceeded, BulkJobsFailed:
			q.Set("status", string(st))
		default:
			return nil, validation(fmt.Sprintf("unknown status %q: use running, preparing, succeeded or failed", string(o.Status)))
		}
	}
	if o.Page == 0 {
		o.Page = 1
	}
	if o.PageSize == 0 {
		o.PageSize = 20
	}
	if o.Page < 1 {
		return nil, validation("page must be 1 or more")
	}
	if o.PageSize < 1 || o.PageSize > 100 {
		return nil, validation("page size must be between 1 and 100")
	}
	q.Set("page", strconv.Itoa(o.Page))
	q.Set("pageSize", strconv.Itoa(o.PageSize))
	var r BulkJobList
	if err := c.Request(ctx, http.MethodGet, "/verify/bulk?"+q.Encode(), nil, &r); err != nil {
		return nil, err
	}
	if r.Items == nil {
		r.Items = []BulkJob{}
	}
	return &r, nil
}

// List is the same as Client.ListBulkJobs.
func (b *BulkService) List(ctx context.Context, opts *ListBulkJobsOptions) (*BulkJobList, error) {
	return b.c.ListBulkJobs(ctx, opts)
}

// CancelBulkJob cancels a bulk job. What is spent stays spent. A job that never started closes at once
// with no charge. A running job stops at its next stop point: the addresses already checked are delivered
// (and charged), the rest come back as unknown (free). Calling it again returns the same answer.
// A job that has already finished returns an *Error with StatusCode 409 (code "already_finished" in Body).
// A team member without the admin role gets an *Error with StatusCode 403 (code "team_role_forbidden" in Body).
func (c *Client) CancelBulkJob(ctx context.Context, jobID string) (*BulkCancelResult, error) {
	id := strings.TrimSpace(jobID)
	if id == "" {
		return nil, validation("job id is required")
	}
	var r BulkCancelResult
	if err := c.Request(ctx, http.MethodPost, "/verify/bulk/"+url.PathEscape(id)+"/cancel", nil, &r); err != nil {
		return nil, err
	}
	if r.JobID == "" {
		r.JobID = id
	}
	return &r, nil
}

// Cancel is the same as Client.CancelBulkJob.
func (b *BulkService) Cancel(ctx context.Context, jobID string) (*BulkCancelResult, error) {
	return b.c.CancelBulkJob(ctx, jobID)
}

func (b *BulkService) Get(ctx context.Context, jobID string) (*BulkJob, error) {
	var job BulkJob
	if err := b.c.Request(ctx, http.MethodGet, "/verify/bulk/"+url.PathEscape(jobID), nil, &job); err != nil {
		return nil, err
	}
	if job.JobID == "" {
		job.JobID = jobID
	}
	return &job, nil
}

func (b *BulkService) Results(ctx context.Context, jobID string) ([]VerifyResult, error) {
	var raw json.RawMessage
	if err := b.c.Request(ctx, http.MethodGet, "/verify/bulk/"+url.PathEscape(jobID)+"/result", nil, &raw); err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return []VerifyResult{}, nil
	}
	if raw[0] == '{' {
		var wrap struct {
			Results []VerifyResult `json:"results"`
		}
		if err := json.Unmarshal(raw, &wrap); err != nil {
			return nil, err
		}
		return wrap.Results, nil
	}
	var list []VerifyResult
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

// Wait polls until the job succeeds, then returns its results.
func (b *BulkService) Wait(ctx context.Context, jobID string, opts *WaitOptions) ([]VerifyResult, error) {
	timeout, delay := 30*time.Minute, 5*time.Second
	var progress func(*BulkJob)
	if opts != nil {
		if opts.Timeout > 0 {
			timeout = opts.Timeout
		}
		if opts.Interval > 0 {
			delay = opts.Interval
		}
		progress = opts.OnProgress
	}
	deadline := time.Now().Add(timeout)
	for {
		job, err := b.Get(ctx, jobID)
		if err != nil {
			return nil, err
		}
		if progress != nil {
			progress(job)
		}
		switch {
		case strings.EqualFold(job.Status, "Succeeded"):
			return b.Results(ctx, jobID)
		case strings.EqualFold(job.Status, "Failed"), strings.EqualFold(job.Status, "Cancelled"):
			msg := fmt.Sprintf("job %s %s", jobID, strings.ToLower(job.Status))
			if job.ErrorMessage != "" {
				msg += ": " + job.ErrorMessage
			}
			return nil, &Error{Kind: ErrJobFailed, Message: msg, Job: job}
		}
		if time.Now().Add(delay).After(deadline) {
			return nil, &Error{Kind: ErrTimeout, Message: fmt.Sprintf("job %s still running after %s", jobID, timeout)}
		}
		if err := sleepCtx(ctx, delay); err != nil {
			return nil, err
		}
		delay = time.Duration(float64(delay) * 1.5)
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
	}
}

// Run creates a job and waits for its results in one call.
func (b *BulkService) Run(ctx context.Context, emails []string, opts *WaitOptions) ([]VerifyResult, error) {
	job, err := b.Create(ctx, emails)
	if err != nil {
		return nil, err
	}
	return b.Wait(ctx, job.JobID, opts)
}
