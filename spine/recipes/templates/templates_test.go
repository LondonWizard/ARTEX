package templates_test

import (
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	recipe "github.com/bcyw/artex/spine/recipes"
	"github.com/bcyw/artex/spine/recipes/templates"
)

type received struct {
	method      string
	contentType string
	body        []byte
	header      http.Header
}

func serve(t *testing.T, build func(recipe.Client, string) (*recipe.Request, error)) received {
	t.Helper()
	result := make(chan received, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
		}
		result <- received{request.Method, request.Header.Get("Content-Type"), body, request.Header.Clone()}
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	request, err := build(server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := request.Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	return <-result
}

func TestGetTemplate(t *testing.T) {
	got := serve(t, func(client recipe.Client, url string) (*recipe.Request, error) {
		return templates.Get{URL: url}.Request(client), nil
	})
	if got.method != http.MethodGet || got.contentType != "" || len(got.body) != 0 {
		t.Fatalf("GET request = %#v", got)
	}
}

func TestJSONPostTemplate(t *testing.T) {
	got := serve(t, func(client recipe.Client, url string) (*recipe.Request, error) {
		return templates.JSONPost{URL: url, Payload: map[string]string{"key": "value"}}.Request(client)
	})
	if got.method != http.MethodPost || got.contentType != "application/json" || string(got.body) != `{"key":"value"}` {
		t.Fatalf("JSON request = %#v", got)
	}
}

func TestJSONPostEncodingError(t *testing.T) {
	_, err := (templates.JSONPost{URL: "https://example.test", Payload: make(chan int)}).Request(nil)
	if err == nil {
		t.Fatal("JSONPost encoding error = nil")
	}
}

func TestFormPostTemplate(t *testing.T) {
	got := serve(t, func(client recipe.Client, endpoint string) (*recipe.Request, error) {
		return templates.FormPost{URL: endpoint, Values: url.Values{"key": {"two words"}, "other": {"a", "b"}}}.Request(client), nil
	})
	if got.method != http.MethodPost || got.contentType != "application/x-www-form-urlencoded" {
		t.Fatalf("form request = %#v", got)
	}
	values, err := url.ParseQuery(string(got.body))
	if err != nil {
		t.Fatal(err)
	}
	if values.Get("key") != "two words" || len(values["other"]) != 2 {
		t.Fatalf("form values = %v", values)
	}
}

func TestMultipartUploadTemplate(t *testing.T) {
	got := serve(t, func(client recipe.Client, url string) (*recipe.Request, error) {
		return templates.MultipartUpload{
			URL:    url,
			Fields: map[string]string{"description": "test file"},
			Files:  []templates.Upload{{FieldName: "upload", FileName: "test.txt", Contents: []byte("file contents")}},
		}.Request(client)
	})
	mediaType, parameters, err := mime.ParseMediaType(got.contentType)
	if err != nil || mediaType != "multipart/form-data" {
		t.Fatalf("multipart content type = %q, %v", got.contentType, err)
	}
	reader := multipart.NewReader(strings.NewReader(string(got.body)), parameters["boundary"])
	part, err := reader.NextPart()
	if err != nil || part.FormName() != "description" {
		t.Fatalf("multipart field = %#v, %v", part, err)
	}
	value, _ := io.ReadAll(part)
	if string(value) != "test file" {
		t.Fatalf("multipart field value = %q", value)
	}
	part, err = reader.NextPart()
	if err != nil || part.FormName() != "upload" || part.FileName() != "test.txt" {
		t.Fatalf("multipart file = %#v, %v", part, err)
	}
	value, _ = io.ReadAll(part)
	if string(value) != "file contents" {
		t.Fatalf("multipart file value = %q", value)
	}
	if _, err := reader.NextPart(); err != io.EOF {
		t.Fatalf("multipart final part error = %v", err)
	}
}

func TestBearerTokenTemplate(t *testing.T) {
	got := serve(t, func(client recipe.Client, url string) (*recipe.Request, error) {
		return templates.BearerToken{URL: url, Token: "secret-token"}.Request(client)
	})
	if got.method != http.MethodGet || got.header.Get("Authorization") != "Bearer secret-token" {
		t.Fatalf("bearer request = %#v", got)
	}
}

func TestBearerTokenRequired(t *testing.T) {
	if _, err := (templates.BearerToken{URL: "https://example.test"}).Request(nil); err == nil {
		t.Fatal("empty bearer token error = nil")
	}
}
