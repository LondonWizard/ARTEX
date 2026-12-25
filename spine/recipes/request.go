package recipe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Client is the control plane's transport. Implementations must not mutate the
// supplied request. The recipe layer never constructs a Client.
type Client interface {
	Do(*http.Request) (*http.Response, error)
}

const (
	DefaultMaxBodyBytes = int64(1 << 20) // 1 MiB
	maxIntValue         = int64(^uint(0) >> 1)
)

var ErrNilClient = errors.New("client is required")

// Request describes one HTTP exchange. MaxBodyBytes bounds response reads.
// MaxRedirects limits redirect following; zero follows none. Request values are
// safe to reuse for concurrent Execute calls when Body is not mutated.
type Request struct {
	Method       string
	URL          string
	Headers      http.Header
	Body         []byte
	Timeout      time.Duration
	Client       Client
	MaxBodyBytes int64
	MaxRedirects int

	bodyLimitSet bool
}

// NewRequest returns a request with a GET method, a 1 MiB body limit, and no
// redirects. The client must be supplied by the caller.
func NewRequest(client Client) *Request {
	return &Request{
		Method:       http.MethodGet,
		Client:       client,
		MaxBodyBytes: DefaultMaxBodyBytes,
	}
}

// SetMethod sets the HTTP method. An empty method retains net/http's GET default.
func (r *Request) SetMethod(method string) *Request {
	r.Method = method
	return r
}

// SetURL sets the absolute or client-supported request URL.
func (r *Request) SetURL(url string) *Request {
	r.URL = url
	return r
}

// SetHeader replaces all values for a header key.
func (r *Request) SetHeader(key, value string) *Request {
	if r.Headers == nil {
		r.Headers = make(http.Header)
	}
	r.Headers.Set(key, value)
	return r
}

// AddHeader appends a value for a header key.
func (r *Request) AddHeader(key, value string) *Request {
	if r.Headers == nil {
		r.Headers = make(http.Header)
	}
	r.Headers.Add(key, value)
	return r
}

// SetBody copies data into the request body.
func (r *Request) SetBody(data []byte) *Request {
	r.Body = bytes.Clone(data)
	return r
}

// SetTimeout limits the exchange using the request context. Zero leaves the
// caller's deadline unchanged.
func (r *Request) SetTimeout(timeout time.Duration) *Request {
	r.Timeout = timeout
	return r
}

// SetMaxBodyBytes limits bytes read from a response. Zero reads no body.
func (r *Request) SetMaxBodyBytes(limit int64) *Request {
	r.MaxBodyBytes = limit
	r.bodyLimitSet = true
	return r
}

// SetMaxRedirects limits redirect following by an injected *http.Client.
// Custom Client implementations must enforce MaxRedirects themselves.
func (r *Request) SetMaxRedirects(limit int) *Request {
	r.MaxRedirects = limit
	return r
}

func (r *Request) bodyLimit() int64 {
	if r.MaxBodyBytes == 0 && !r.bodyLimitSet {
		return DefaultMaxBodyBytes
	}
	return r.MaxBodyBytes
}

func (r *Request) httpRequest(ctx context.Context) (*http.Request, error) {
	if r.Client == nil {
		return nil, ErrNilClient
	}
	if ctx == nil {
		return nil, errors.New("context is required")
	}
	if r.MaxBodyBytes < 0 {
		return nil, errors.New("body limit must not be negative")
	}
	if r.MaxRedirects < 0 {
		return nil, fmt.Errorf("redirect limit must not be negative: %d", r.MaxRedirects)
	}
	request, err := http.NewRequestWithContext(ctx, r.Method, r.URL, bytes.NewReader(r.Body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	request.Header = r.Headers.Clone()
	return request, nil
}

// do sends the request through the injected Client and nothing else.
//
// It deliberately does NOT type-assert to *http.Client and does NOT install a
// CheckRedirect policy. Redirect following is policy: the control plane owns it,
// because a redirect is an outbound request to a host that the scope gate has not
// seen. Reaching around the injected Client to rewire redirect handling would move
// that decision into this package and let a recipe follow a Location into a host
// the caller never authorised. MaxRedirects is therefore a declared intent that the
// injected Client is responsible for honouring; this layer only records it.
func (r *Request) do(request *http.Request) (*http.Response, error) {
	return r.Client.Do(request)
}

// Execute sends exactly one request through the injected Client. It neither
// retries nor supplies authentication. A returned response body is always
// closed. Client errors are returned with a nil observation.
func (r *Request) Execute(ctx context.Context) (*Observation, error) {
	start := time.Now()
	request, err := r.httpRequest(ctx)
	if err != nil {
		return nil, err
	}
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
		request = request.WithContext(ctx)
	}
	response, err := r.do(request)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, fmt.Errorf("execute request: %w", err)
	}
	if response == nil {
		return nil, errors.New("execute request: client returned nil response")
	}
	if response.Body == nil {
		response.Body = http.NoBody
	}
	defer response.Body.Close()

	limit := r.bodyLimit()
	readLimit := limit + 1
	if limit == maxIntValue {
		readLimit = maxIntValue
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, readLimit))
	if int64(len(body)) > limit {
		body = body[:limit+1]
	}
	observation := NewObservation()
	observation.StatusCode = response.StatusCode
	observation.Status = response.Status
	observation.Headers = response.Header.Clone()
	observation.Body = newBoundedBody(limit)
	observation.Duration = time.Since(start)
	observation.Body.Append(body)
	if observation.Body.Truncated() {
		observation.SetSignal("body_truncated", "true")
	}
	if readErr != nil {
		return observation, fmt.Errorf("read response body: %w", readErr)
	}
	return observation, nil
}

func newBoundedBody(limit int64) BoundedBody {
	if limit > maxIntValue {
		return BoundedBody{limit: limit}
	}
	return NewBoundedBody(int(limit))
}
