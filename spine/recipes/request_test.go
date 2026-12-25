package recipe_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	recipe "github.com/bcyw/artex/spine/recipes"
)

type recordingClient struct {
	mu           sync.Mutex
	requests     []*http.Request
	bodies       []string
	response     *http.Response
	responseBody string
	err          error
	delay        time.Duration
}

func (c *recordingClient) Do(request *http.Request) (*http.Response, error) {
	if c.delay > 0 {
		select {
		case <-time.After(c.delay):
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var body string
	if request.Body != nil {
		data, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		body = string(data)
	}
	c.requests = append(c.requests, request.Clone(request.Context()))
	c.bodies = append(c.bodies, body)
	if c.response != nil {
		response := *c.response
		response.Header = c.response.Header.Clone()
		if c.response.Body != nil && c.response.Body != http.NoBody {
			if c.responseBody == "" {
				data, err := io.ReadAll(c.response.Body)
				if err != nil {
					return nil, err
				}
				_ = c.response.Body.Close()
				response.Body = io.NopCloser(strings.NewReader(string(data)))
			} else {
				response.Body = io.NopCloser(strings.NewReader(c.responseBody))
			}
		}
		return &response, c.err
	}
	return nil, c.err
}

func (c *recordingClient) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.requests)
}

func response(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusCreated,
		Status:     "201 Created",
		Header:     http.Header{"X-Result": {"kept"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func clientWithResponse(body string) *recordingClient {
	return &recordingClient{response: response(body), responseBody: body}
}

func TestRequestBuilders(t *testing.T) {
	client := &recordingClient{}
	request := recipe.NewRequest(client)
	if request.Method != http.MethodGet || request.Client != client {
		t.Fatalf("NewRequest = %#v", request)
	}
	if request.MaxBodyBytes != recipe.DefaultMaxBodyBytes || request.MaxRedirects != 0 {
		t.Fatalf("NewRequest limits = %d, %d", request.MaxBodyBytes, request.MaxRedirects)
	}
	body := []byte("payload")
	got := request.SetMethod(http.MethodPost).SetURL("https://example.test/path").
		SetHeader("X-One", "first").AddHeader("X-One", "second").
		SetHeader("X-Two", "value").SetHeader("X-One", "last").
		SetBody(body).SetTimeout(time.Second).SetMaxBodyBytes(12).SetMaxRedirects(2)
	body[0] = 'X'
	if got != request {
		t.Fatal("builder did not return its receiver")
	}
	if request.Method != http.MethodPost || request.URL != "https://example.test/path" {
		t.Fatalf("method/URL = %q %q", request.Method, request.URL)
	}
	if request.Headers.Get("X-One") != "last" || request.Headers.Get("X-Two") != "value" {
		t.Fatalf("headers = %v", request.Headers)
	}
	if string(request.Body) != "payload" {
		t.Fatalf("body was not copied: %q", request.Body)
	}
	if request.Timeout != time.Second || request.MaxBodyBytes != 12 || request.MaxRedirects != 2 {
		t.Fatalf("options = %v %d %d", request.Timeout, request.MaxBodyBytes, request.MaxRedirects)
	}
}

func TestRequestExecute(t *testing.T) {
	tests := []struct {
		name          string
		method        string
		url           string
		bodyLimit     int64
		client        *recordingClient
		response      *http.Response
		err           error
		wantBody      string
		wantTruncated bool
		wantErr       bool
	}{
		{name: "full body", bodyLimit: 5, response: response("hello"), wantBody: "hello"},
		{name: "truncated body", bodyLimit: 3, response: response("hello"), wantBody: "hel", wantTruncated: true},
		{name: "nil response body", bodyLimit: 5, response: &http.Response{StatusCode: 204, Header: make(http.Header)}},
		{name: "transport error", bodyLimit: 5, err: errors.New("transport failed"), wantErr: true},
		{name: "nil response", bodyLimit: 5, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &recordingClient{response: tt.response, err: tt.err}
			request := recipe.NewRequest(client).SetURL("https://example.test").SetMaxBodyBytes(tt.bodyLimit)
			observation, err := request.Execute(context.Background())
			if (err != nil) != tt.wantErr {
				t.Fatalf("Execute error = %v, want error %v", err, tt.wantErr)
			}
			if tt.wantErr {
				if observation != nil {
					t.Fatalf("observation = %#v, want nil", observation)
				}
			} else {
				if observation.StatusCode != tt.response.StatusCode || observation.Status != tt.response.Status {
					t.Fatalf("status = %d %q", observation.StatusCode, observation.Status)
				}
				if observation.Headers.Get("X-Result") != tt.response.Header.Get("X-Result") {
					t.Fatalf("headers = %v", observation.Headers)
				}
				if observation.Body.String() != tt.wantBody || observation.Body.Truncated() != tt.wantTruncated {
					t.Fatalf("body = %q, truncated = %v", observation.Body.String(), observation.Body.Truncated())
				}
				if got := observation.Signals["body_truncated"] == "true"; got != tt.wantTruncated {
					t.Fatalf("truncation signal = %v, want %v", got, tt.wantTruncated)
				}
				if tt.wantTruncated && observation.Body.Discarded() != 1 {
					t.Fatalf("discarded = %d, want 1", observation.Body.Discarded())
				}
				if observation.Duration < 0 {
					t.Fatalf("duration = %v", observation.Duration)
				}
			}
			if client.calls() != 1 {
				t.Fatalf("client calls = %d, want 1", client.calls())
			}
		})
	}
}

func TestRequestExecuteTable(t *testing.T) {
	tests := []struct {
		name, method, url string
		bodyLimit         int64
		responseBody      string
		wantBody          string
		wantTruncated     bool
	}{
		{name: "full body", method: http.MethodGet, url: "/full", bodyLimit: 5, responseBody: "hello", wantBody: "hello"},
		{name: "truncated body", method: http.MethodPost, url: "/bounded", bodyLimit: 3, responseBody: "hello", wantBody: "hel", wantTruncated: true},
		{name: "zero body limit", method: http.MethodGet, url: "/empty", bodyLimit: 0, responseBody: "hello", wantTruncated: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotMethod, gotPath string
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				gotMethod, gotPath = request.Method, request.URL.Path
				_, _ = writer.Write([]byte(tt.responseBody))
			}))
			defer server.Close()
			request := recipe.NewRequest(server.Client()).SetMethod(tt.method).SetURL(server.URL + tt.url).SetMaxBodyBytes(tt.bodyLimit)
			observation, err := request.Execute(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if gotMethod != tt.method || gotPath != tt.url {
				t.Fatalf("server got %s %s", gotMethod, gotPath)
			}
			if observation.Body.String() != tt.wantBody || observation.Body.Truncated() != tt.wantTruncated {
				t.Fatalf("body = %q, truncated = %v", observation.Body.String(), observation.Body.Truncated())
			}
			if got := observation.Signals["body_truncated"] == "true"; got != tt.wantTruncated {
				t.Fatalf("truncation signal = %v, want %v", got, tt.wantTruncated)
			}
			if tt.wantTruncated && observation.Body.Discarded() != 1 {
				t.Fatalf("discarded = %d, want 1", observation.Body.Discarded())
			}
		})
	}
}

func TestRequestExecuteValidation(t *testing.T) {
	tests := []struct {
		name    string
		request *recipe.Request
		ctx     context.Context
	}{
		{name: "nil client", request: recipe.NewRequest(nil).SetURL("https://example.test"), ctx: context.Background()},
		{name: "invalid URL", request: recipe.NewRequest(&recordingClient{}).SetURL("://bad"), ctx: context.Background()},
		{name: "negative body limit", request: recipe.NewRequest(&recordingClient{}).SetURL("https://example.test").SetMaxBodyBytes(-1), ctx: context.Background()},
		{name: "negative redirect limit", request: recipe.NewRequest(&recordingClient{}).SetURL("https://example.test").SetMaxRedirects(-1), ctx: context.Background()},
		{name: "nil context", request: recipe.NewRequest(&recordingClient{}).SetURL("https://example.test"), ctx: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			observation, err := tt.request.Execute(tt.ctx)
			if err == nil || observation != nil {
				t.Fatalf("Execute = %#v, %v; want nil, error", observation, err)
			}
		})
	}
}

func TestRequestTimeout(t *testing.T) {
	client := &recordingClient{delay: 200 * time.Millisecond}
	request := recipe.NewRequest(client).SetURL("https://example.test").SetTimeout(time.Millisecond)
	if _, err := request.Execute(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Execute error = %v, want deadline exceeded", err)
	}
}

func TestRequestExecuteHTTPEcho(t *testing.T) {
	var method, header, body string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		method = request.Method
		header = request.Header.Get("X-Test")
		data, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
		}
		body = string(data)
		writer.Header().Set("X-Server", "response")
		writer.WriteHeader(http.StatusAccepted)
		_, _ = writer.Write([]byte("response body"))
	}))
	defer server.Close()

	request := recipe.NewRequest(server.Client()).SetMethod(http.MethodPatch).SetURL(server.URL).
		SetHeader("X-Test", "sent").SetBody([]byte("request body"))
	observation, err := request.Execute(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPatch || header != "sent" || body != "request body" {
		t.Fatalf("server received %q %q %q", method, header, body)
	}
	if observation.StatusCode != http.StatusAccepted || observation.Headers.Get("X-Server") != "response" || observation.Body.String() != "response body" {
		t.Fatalf("observation = %#v", observation)
	}
}

func TestRequestDefaultBodyLimit(t *testing.T) {
	client := clientWithResponse("0123456789")
	request := recipe.NewRequest(client).SetURL("https://example.test")
	request.MaxBodyBytes = 0
	observation, err := request.Execute(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if observation.Body.String() != "0123456789" || observation.Body.Truncated() {
		t.Fatalf("default body limit changed: %q", observation.Body.String())
	}
}

func TestRequestZeroBodyLimit(t *testing.T) {
	client := clientWithResponse("hello")
	request := recipe.NewRequest(client).SetURL("https://example.test").SetMaxBodyBytes(0)
	observation, err := request.Execute(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if observation.Body.Len() != 0 || !observation.Body.Truncated() {
		t.Fatalf("zero-limit observation = %#v", observation)
	}
}

// Redirect following is the injected Client's policy, not this layer's. These tests
// pin that boundary. Following a Location is an outbound request to a host the scope
// gate has not authorised, so the decision cannot live in a recipe.
func TestRequestRedirectsNotFollowedByLayer(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hits++
		http.Redirect(writer, request, "/next", http.StatusFound)
	}))
	defer server.Close()

	// A client that never follows redirects: the control plane's default policy.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	observation, err := recipe.NewRequest(client).
		SetURL(server.URL).
		SetMaxRedirects(3).
		Execute(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if observation.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want %d", observation.StatusCode, http.StatusFound)
	}
	if hits != 1 {
		t.Fatalf("server saw %d requests, want 1: the recipe layer followed a redirect", hits)
	}
}

func TestRequestMaxRedirectsIsDeclaredNotEnforced(t *testing.T) {
	request := recipe.NewRequest(clientWithResponse("ok")).
		SetURL("https://example.test").
		SetMaxRedirects(2)
	if request.MaxRedirects != 2 {
		t.Fatalf("MaxRedirects = %d, want 2", request.MaxRedirects)
	}
	if _, err := request.Execute(context.Background()); err != nil {
		t.Fatalf("execute: %v", err)
	}
}

func TestRequestConcurrentExecute(t *testing.T) {
	request := recipe.NewRequest(clientWithResponse("ok")).SetURL("https://example.test").SetBody([]byte("data"))
	var wait sync.WaitGroup
	for i := 0; i < 10; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			observation, err := request.Execute(context.Background())
			if err != nil || observation.Body.String() != "ok" {
				t.Errorf("Execute = body %q, err %v", observation.Body.String(), err)
			}
		}()
	}
	wait.Wait()
}

func TestRequestResponseBodyClosed(t *testing.T) {
	body := &trackingBody{Reader: strings.NewReader("data")}
	client := &recordingClient{response: &http.Response{Body: body, Header: make(http.Header)}}
	request := recipe.NewRequest(client).SetURL("https://example.test")
	if _, err := request.Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !body.closed {
		t.Fatal("response body was not closed")
	}
}

func TestRequestResponseBodyClosedOnError(t *testing.T) {
	body := &trackingBody{Reader: strings.NewReader("data")}
	client := &recordingClient{response: &http.Response{Body: body, Header: make(http.Header)}, err: errors.New("failed")}
	request := recipe.NewRequest(client).SetURL("https://example.test")
	if _, err := request.Execute(context.Background()); err == nil {
		t.Fatal("Execute error = nil")
	}
	if !body.closed {
		t.Fatal("response body was not closed after error")
	}
}

type trackingBody struct {
	io.Reader
	closed bool
}

func (b *trackingBody) Close() error {
	b.closed = true
	return nil
}
