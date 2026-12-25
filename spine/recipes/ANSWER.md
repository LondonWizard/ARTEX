# Delivery notes

## Built

- `recipe.go`: the requested `Recipe` interface and a synchronized `Registry`
  supporting exact-name registration/lookup and deterministic name/category
  enumeration. Its zero value is usable.
- `request.go`: a fluent request builder with method, URL, headers, copied byte
  body, timeout, response-body limit, redirect limit, and injected `Client`.
  `Execute` sends through that client only and performs no retries or implicit
  authentication. Injected `*http.Client` redirect handling is bounded by a
  per-request shallow copy.
- `observation.go`: status, headers, elapsed duration, bounded body, and derived
  signals. `BoundedBody` supports repeated appends, byte-safe truncation,
  discarded-byte accounting, independent byte copies, and truncation reporting.
- `templates/templates.go`: compile-checked GET, JSON POST, form POST,
  multipart upload, and bearer-token GET shapes. Each accepts the injected
  client; none creates a transport or executes a request.
- `registry_test.go`, `request_test.go`, `observation_test.go`, and
  `templates/templates_test.go`: registry and boundary tables, `httptest`
  integration tests, timeout/redirect/body-close/concurrency checks, and all
  template encodings.
- `go.mod`: standalone module `github.com/bcyw/artex/recipe`, standard library
  only. No changes were made to the checked-in ARTEX repository.

## Interface friction

`/workspace` did not exist in this environment. In particular,
`/workspace/INTERFACE.md` was absent. The actual job workspace contained only
an empty `out/` directory and the existing ARTEX repository. Deliverables are
therefore in `out/`, using the requirements in the job prompt. Compatibility
with the missing control-plane declarations could not be verified.

The requested `Probe(ctx, *Request)` signature does not provide a separate
execution-options argument. A custom implementation of the natural `Client`
interface (`Do(*http.Request)`) can consequently read `MaxRedirects` only if it
also retains the parent `Request`; a plain `*http.Request` does not carry that
limit. This layer enforces redirect limits for an injected `*http.Client` by
copying the client and wrapping `CheckRedirect`, preserving its transport and
other fields. Custom clients must enforce `Request.MaxRedirects` themselves.
The control plane should either use `*http.Client` directly, accept that
contract, or extend `Client.Do` with execution options (including redirect
limit) if it uses a wrapper client.

Request bodies are copied `[]byte` values, and multipart bodies are buffered.
This makes reuse safe and supports replay by an injected HTTP client, but it is
not suitable for streaming arbitrarily large uploads. A streaming/upload-size
API would require another interface decision.

## Deliberately left out

- No concrete service-specific probes; only the five requested request shapes.
- No executable discovery or `Requires` enforcement; the registry records the
  metadata but does not inspect the host.
- No cookie management, proxy setup, TLS configuration, retry logic, redirect
  target reauthorization, response decoding, or derived-signal extraction.
- No request-body size limit or streaming upload API.
- No mutation/replacement API in the registry.

## Verification

The following completed successfully in `out/` with Go 1.26.8:

```text
go build ./...
go test ./... -count=1
go vet ./...
go test -race ./... -count=1
```
