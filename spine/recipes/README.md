# Recipe layer

The `recipe` package composes HTTP requests and records bounded observations.
The caller supplies the transport, so the control plane retains responsibility
for scope, certificate validation, authentication budgets, and connection use.
It uses only the Go standard library.

## Adding a recipe

Implement `recipe.Recipe` in the main module or a package importing
`github.com/bcyw/artex/recipe`:

```go
type HeadersRecipe struct{}

func (HeadersRecipe) Name() string        { return "http.headers" }
func (HeadersRecipe) Category() string    { return "http" }
func (HeadersRecipe) Description() string { return "Read HTTP response headers" }
func (HeadersRecipe) Requires() []string  { return nil }

func (HeadersRecipe) Probe(ctx context.Context, request *recipe.Request) (*recipe.Observation, error) {
    // The recipe selects its endpoint and method. The control plane supplies
    // request.Client and the body/redirect limits before invoking Probe.
    return request.SetMethod(http.MethodGet).Execute(ctx)
}
```

Register an instance during application composition:

```go
var recipes recipe.Registry
if err := recipes.Register(HeadersRecipe{}); err != nil {
    return err
}
```

Names and categories are exact and case-sensitive. Blank names, nil recipes,
and duplicate names are rejected. `Lookup` retrieves by name; `List` and
`ByCategory` return recipes sorted by name. A registry's zero value is ready to
use. Recipes should treat `Requires` as an immutable list.

`Probe` receives the request assembled by the control plane. It must use that
request's injected client rather than constructing another transport. Recipes
that invoke external programs must name each executable in `Requires`.

## Request construction

`NewRequest(client)` starts a GET with a 1 MiB response-body limit and no
redirects. Use `SetMethod`, `SetURL`, `SetHeader`, `AddHeader`, `SetBody`, and
`SetTimeout` to prepare it. `SetBody` copies its input. `Execute` performs one
call through the injected `Client` and returns an `Observation`.

```go
request := recipe.NewRequest(controlPlaneClient).
    SetURL(endpoint).
    SetTimeout(5 * time.Second)
observation, err := request.Execute(ctx)
```

The caller may directly set `MaxBodyBytes` to a nonnegative limit. A literal
zero-valued `Request` uses the default limit; `SetMaxBodyBytes(0)` explicitly
retains no body bytes. Negative limits and negative redirect limits are errors.
`Execute` rejects a nil client or nil context.

The `templates` package provides compile-checked request shapes:

- `templates.Get{URL: ...}`
- `templates.JSONPost{URL: ..., Payload: ...}`
- `templates.FormPost{URL: ..., Values: url.Values{...}}`
- `templates.MultipartUpload{URL: ..., Fields: ..., Files: ...}`
- `templates.BearerToken{URL: ..., Token: ...}`

Each template has a `Request` method taking the injected client. JSON and
multipart bodies are encoded with the standard library. Multipart fields and
file contents are buffered in memory. Bearer tokens are required and are not
trimmed or otherwise transformed. Templates do not execute requests.

## Guarantees

- **Injected transport:** there is no package-level HTTP client, default client,
  socket dialer, or transport construction. Every execution calls the client
  supplied in the request.
- **Bounded response bodies:** at most the configured number of bytes is
  retained. One extra byte is read to detect truncation. `Body.Truncated()`
  reports truncation, `Body.Discarded()` reports known discarded bytes, and the
  observation signal `body_truncated` is set to `"true"` when truncation occurs.
- **No implicit retries:** `Execute` invokes its client once. There is no retry
  loop, backoff, or authentication refresh.
- **No implicit authentication:** only explicitly configured headers are sent.
- **Response lifecycle:** response bodies are closed after bounded reading, and
  on a client error accompanied by a response. Status, headers, timing, and the
  retained body are copied into the observation.
- **Concurrency:** registry access is synchronized. A request can be executed
  concurrently if its configuration is not being changed and its client is safe
  for concurrent use. A bounded body or observation must not be appended to or
  mutated concurrently.

`BoundedBody` can also be used directly. `NewBoundedBody(n)` retains at most `n`
bytes; `Append` is safe for repeated writes, including partial UTF-8 sequences.
`Bytes` returns a copy. The zero value retains no bytes.

## Redirects

For an injected `*http.Client`, `Execute` makes a shallow copy of the client and
enforces `MaxRedirects` without changing the original client's transport,
cookie jar, timeout, or redirect callback. The default zero limit returns the
first redirect response as an observation. At a positive limit, the response
that exceeds the limit is likewise returned rather than followed.

A custom `Client` implementation must enforce the request's `MaxRedirects`
itself: its `Do(*http.Request)` signature has no separate options argument.
Consequently, redirect limiting for custom clients is a contract, not something
this layer can enforce. Control-plane clients should expose the configured
limit to their redirect logic. See `ANSWER.md` for this interface friction.

## Tests

```sh
go build ./...
go test ./...
go vet ./...
go test -race ./...
```

Tests cover the registry, request validation and execution, bounded bodies,
response closing, timeouts, redirect behavior, concurrent execution, and all
five templates. HTTP integration tests use `httptest` servers only.
