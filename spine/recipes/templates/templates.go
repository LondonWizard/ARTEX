// Package templates contains compile-checked HTTP request shapes.
package templates

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"

	recipe "github.com/bcyw/artex/spine/recipes"
)

// Get is a plain GET shape.
type Get struct {
	URL string
}

// Request builds a plain GET request with the injected client.
func (t Get) Request(client recipe.Client) *recipe.Request {
	return recipe.NewRequest(client).SetURL(t.URL)
}

// JSONPost is a JSON POST shape. Payload is encoded by encoding/json.
type JSONPost struct {
	URL     string
	Payload any
}

// Request builds a JSON POST request with the injected client.
func (t JSONPost) Request(client recipe.Client) (*recipe.Request, error) {
	body, err := json.Marshal(t.Payload)
	if err != nil {
		return nil, fmt.Errorf("encode JSON template: %w", err)
	}
	request := recipe.NewRequest(client).
		SetMethod(http.MethodPost).
		SetURL(t.URL).
		SetHeader("Content-Type", "application/json").
		SetBody(body)
	return request, nil
}

// FormPost is an application/x-www-form-urlencoded POST shape.
type FormPost struct {
	URL    string
	Values url.Values
}

// Request builds a form POST request with the injected client.
func (t FormPost) Request(client recipe.Client) *recipe.Request {
	return recipe.NewRequest(client).
		SetMethod(http.MethodPost).
		SetURL(t.URL).
		SetHeader("Content-Type", "application/x-www-form-urlencoded").
		SetBody([]byte(t.Values.Encode()))
}

// Upload is one multipart file. Contents are copied into the multipart body.
type Upload struct {
	FieldName string
	FileName  string
	Contents  []byte
}

// MultipartUpload is a multipart/form-data POST shape.
type MultipartUpload struct {
	URL    string
	Fields map[string]string
	Files  []Upload
}

// Request builds a multipart POST request with the injected client.
func (t MultipartUpload) Request(client recipe.Client) (*recipe.Request, error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for key, value := range t.Fields {
		if err := writer.WriteField(key, value); err != nil {
			return nil, fmt.Errorf("encode multipart field: %w", err)
		}
	}
	for _, file := range t.Files {
		part, err := writer.CreateFormFile(file.FieldName, file.FileName)
		if err != nil {
			return nil, fmt.Errorf("encode multipart file: %w", err)
		}
		if _, err := part.Write(file.Contents); err != nil {
			return nil, fmt.Errorf("encode multipart contents: %w", err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("close multipart body: %w", err)
	}
	request := recipe.NewRequest(client).
		SetMethod(http.MethodPost).
		SetURL(t.URL).
		SetHeader("Content-Type", writer.FormDataContentType()).
		SetBody(body.Bytes())
	return request, nil
}

// BearerToken is a GET shape carrying a bearer token. The token is used exactly
// as supplied; no authentication is attempted when it is empty.
type BearerToken struct {
	URL   string
	Token string
}

// Request builds a request with an Authorization header when Token is nonempty.
func (t BearerToken) Request(client recipe.Client) (*recipe.Request, error) {
	if t.Token == "" {
		return nil, fmt.Errorf("bearer token is required")
	}
	request := recipe.NewRequest(client).
		SetURL(t.URL).
		SetHeader("Authorization", "Bearer "+t.Token)
	return request, nil
}
