# SMTPing Email Verifier for Go

Official Go SDK for the [SMTPing](https://smtping.com) email verification API.

- Go 1.21 or later, standard library only
- `context.Context` on every call, typed errors usable with `errors.Is`
- Automatic retries that never create the same list, or charge the same check, twice
- Bulk jobs up to 100,000 addresses, with polling built in

## Install

```bash
go get github.com/smtping/smtping-go
```

Create an API key in the [SMTPing dashboard](https://app.smtping.com). Pass it with `smtping.WithAPIKey` or set `SMTPING_API_KEY`.

## Verify one address

```go
import "github.com/smtping/smtping-go"

client, err := smtping.New() // reads SMTPING_API_KEY, or smtping.New(smtping.WithAPIKey("sk_live_..."))
if err != nil {
	log.Fatal(err)
}

r, err := client.Verify(ctx, "jane@example.com")
fmt.Println(r.Status, r.Band()) // valid safe
```

Every result has a `Band()` for simple routing:

| band | statuses | action |
| --- | --- | --- |
| `BandSafe` | valid, alias | send |
| `BandAvoid` | invalid, spamtrap, disposable, blacklisted, complainer, spambot, inbox_full | remove |
| `BandJudgement` | catchall, risky, risky_legacy, unknown, role and others | your call |

The band comes from the API. If a response has none, it is derived from the status.

Three statuses that are easy to mix up:

- `catchall`: The domain accepts every address and this one could not be confirmed. Send carefully, in small batches.
- `risky`: We checked this address, but nothing proves that the mailbox exists or not. Send only to people who opened or clicked recently, in small batches. Charged like every verdict. Only unknown is free.
- `unknown`: We could not check this address this time, for example because its DNS did not answer. Unknown is free: check it again later.

New statuses can be added later. One your version does not know is passed through as is, with the band of the API.

In the `Summary` of a bulk job, `Risky` is the total of every address that is not valid, invalid or unknown. The `risky` status alone is counted in `RiskyBreakdown["riskyVerdict"]`, and is already part of that total: do not add the two.

### Catch-all domains

A catch-all domain accepts every address, so most checkers stop there. SMTPing still gives many of these addresses a clear answer, valid or invalid: we call them catch-all resolved. The ones that stay `catchall` could not be confirmed.

```go
r, err := client.Verify(ctx, "jane@example.com")
if err == nil && r.CatchAllResolved != nil {
	fmt.Println(r.CatchAllDomain, *r.CatchAllResolved) // yes true
}
```

- `CatchAllDomain`: `yes`, `no` or `unknown`. The domain's mail server accepts every address.
- `CatchAllResolved`: true when the domain is catch-all and the address still got a clear verdict, valid or invalid. Otherwise false.
- `BulkSummary.CatchAllResolvedValid` and `BulkSummary.CatchAllResolvedInvalid`: how many addresses of a bulk job are catch-all resolved. They are already part of the valid and invalid counts: do not add them to a total.

All of them are empty or nil for old results, and the two counts also while a list runs. That means "not known", not "no" and not 0.

## Verify a list

Small lists with parallel single calls:

```go
rows := client.VerifyMany(ctx, []string{"a@example.com", "b@example.com"}, 5)
```

Large lists as one bulk job:

```go
rows, err := client.Bulk.Run(ctx, emails, &smtping.WaitOptions{
	OnProgress: func(j *smtping.BulkJob) { fmt.Println(j.ProcessedEmails) },
})
for _, x := range rows {
	if x.Band() == smtping.BandSafe {
		// send
	}
}
```

Or step by step with `Bulk.Create`, `Bulk.Get`, `Bulk.Wait` and `Bulk.Results`.

## Bulk progress / list jobs

Lost the job id, or the list was started from the dashboard or an integration? List the account's jobs, newest first:

```go
page, err := client.ListBulkJobs(ctx, &smtping.ListBulkJobsOptions{Status: smtping.BulkJobsRunning})
// or client.Bulk.List(ctx, nil) for every job
for _, j := range page.Items {
	fmt.Println(j.JobID, j.Source, j.ProcessedEmails, "/", j.TotalEmails)
	if j.RemainingEmails != nil {
		fmt.Println(*j.RemainingEmails, "left")
	}
}
```

`Status` is optional: `BulkJobsRunning`, `BulkJobsPreparing`, `BulkJobsSucceeded` or `BulkJobsFailed` (another value returns `ErrValidation`). `BulkJobsQueued` and the string `"queued"` still work as old names for `BulkJobsPreparing`, but they are deprecated. `Page` starts at 1 and `PageSize` goes from 1 to 100 (default 20); the page also has `TotalCount` and `TotalPages`.

`Bulk.Get` returns the same fields plus `Summary`. While the job is processing, `Summary` holds the counts so far; once it has succeeded, the final counts. A job's `Status` is `Preparing` (waiting to start), `Paused`, `Processing`, `Succeeded` or `Failed`. `QueuePosition` is set only while the job is Preparing (1 means next to start). For a failed job, `ErrorMessage` is a plain sentence you can show to your customer. For older jobs `TotalEmails` is 0 and `RemainingEmails` is nil. `FileName` is nil for API jobs.

## Cancel a bulk job

```go
r, err := client.CancelBulkJob(ctx, jobID) // or client.Bulk.Cancel(ctx, jobID)
if err == nil {
	fmt.Println(r.Status, r.Cancelled, r.Message)
}
```

What is spent stays spent. A job that never started closes at once with no charge. A running job delivers the addresses already checked (charged) and returns the rest as unknown (free). Calling it again gives the same answer. A job that has already finished returns an `*smtping.Error` with `StatusCode` 409 (`"code":"already_finished"` in `Body`). A team member without the admin role gets an `*smtping.Error` with `StatusCode` 403 and kind `ErrAuthentication` (`"code":"team_role_forbidden"` in `Body`). `Bulk.Get` and each item of `ListBulkJobs` carry `Cancelled` (false for a job that finished in full).

## Threat list checks

```go
trap, err := client.Check(ctx, smtping.CheckSpamtrap, "jane@example.com")
fmt.Println(trap.Matched, trap.Source)
// also: CheckDisposable, CheckSpambot, CheckComplainer

// up to 1,000 addresses in one call
batch, err := client.CheckBatch(ctx, smtping.CheckDisposable, emails)
```

## Offline check

Answers from the threat lists and earlier full verifications, without an SMTP call.

```go
r, err := client.VerifyOffline(ctx, "jane@example.com")
fmt.Println(r.Status, r.Reasons) // reject [spamtrap role]
if r.VerifiedAt != nil {
	fmt.Println(*r.Source, r.VerifiedAt) // history 2026-11-30 08:15:00 +0000 UTC
}
```

`Status` is `reject` (with `Reasons`), a verdict of an earlier verification, or `unknown`. Credits: 1 for a reject or a history verdict, 0 for unknown; 1 available credit is required.

## Catch-all check

Pass a domain, or an email address (only its domain is checked).

```go
c, err := client.CheckCatchall(ctx, "example.com") // or "jane@example.com"
fmt.Println(c.Result, c.Matched) // catchall true
```

`Result` is `catchall`, `not_catchall` or `unknown`. Credits: 1 for a new answer, 0 when cached or unknown.

## Credits

```go
credits, err := client.Credits(ctx)
fmt.Println(credits.Remaining)
```

## Errors

```go
_, err := client.Verify(ctx, "jane@example.com")
switch {
case errors.Is(err, smtping.ErrInsufficientCredits):
	// top up
case err != nil:
	var e *smtping.Error
	if errors.As(err, &e) {
		fmt.Println(e.StatusCode, e.Message)
	}
}
```

Kinds: `ErrAuthentication`, `ErrInsufficientCredits`, `ErrRateLimit`, `ErrValidation`, `ErrJobFailed`, `ErrTimeout`, `ErrNetwork`, `ErrAPI`.

## Options

| option | default | |
| --- | --- | --- |
| `WithAPIKey` | `SMTPING_API_KEY` | required |
| `WithBaseURL` | `https://api.smtping.com/api/v1` | |
| `WithTimeout` | 60 seconds | per request |
| `WithMaxRetries` | `3` | 429 and 503; for reads also network errors and every 5xx |
| `WithHTTPClient` | `http.DefaultClient` | |

## CLI

The module also ships the `smtping` command, as a single binary with no runtime.

```bash
brew install smtping/tap/smtping                      # macOS, Linux
scoop bucket add smtping https://github.com/smtping/scoop-bucket
scoop install smtping                                 # Windows
curl -fsSL https://smtping.com/install.sh | sh        # macOS, Linux
irm https://smtping.com/install.ps1 | iex             # Windows PowerShell
go install github.com/smtping/smtping-go/cmd/smtping@latest
```

Bulk jobs from the terminal:

```bash
smtping bulk leads.csv                     # submit a list, prints the job id
smtping status <job-id>                    # progress of one job
smtping jobs                               # your jobs from every source, newest first
smtping jobs --status running --page 2 --page-size 50
smtping cancel <job-id>                    # asks first; --yes to skip the question
```

`smtping jobs` shows the job id, the file name or source, the status (`Preparing`, `Paused`, `Processing`, `Succeeded` or `Failed`), the addresses verified out of the total with what is left, and when the job was created. `--status` takes `running`, `preparing`, `paused`, `succeeded` or `failed`; `paused` shows the paused lists of the page. Add `--json` for the full page.

`smtping cancel` explains what a cancel does before it asks: the addresses already verified are delivered and charged, the others are not checked and not charged, and a list that has not started yet costs nothing. A team member without the admin role gets "Only a team admin can cancel this list." (exit code 1).

Binaries for Linux, macOS and Windows (amd64, arm64) are attached to every [release](https://github.com/smtping/smtping-go/releases). Commands, output and exit codes are the same as the npm CLI: see [smtping.com/cli](https://smtping.com/cli).

## Links

- [API documentation](https://smtping.com/docs)
- [Pricing](https://smtping.com/pricing)
- Support: support@smtping.com
- Blog: [SMTPedia](https://smtpedia.com)

MIT License
