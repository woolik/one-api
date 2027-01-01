package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const userStatusEnabled = 1

type DatabagAccount struct {
	AccountID uint32 `json:"accountId"`
	GUID      string `json:"guid"`
	Handle    string `json:"handle"`
	Disabled  bool   `json:"disabled"`
}

type DatabagProfile struct {
	GUID   string `json:"guid"`
	Handle string `json:"handle"`
}

type DatabagClient interface {
	Authenticate(ctx context.Context) error
	Accounts(ctx context.Context) ([]DatabagAccount, error)
	CreateAccount(ctx context.Context, username string) (DatabagProfile, error)
	SetDisabled(ctx context.Context, accountID uint32, disabled bool) error
}

type HTTPDatabagClient struct {
	baseURL    *url.URL
	adminToken string
	session    string
	httpClient *http.Client
}

func NewDatabagClient(baseURL *url.URL, adminToken string) (*HTTPDatabagClient, error) {
	if adminToken == "" {
		return nil, fmt.Errorf("Databag admin token must not be empty")
	}
	normalized := *baseURL
	normalized.Path = strings.TrimSuffix(normalized.Path, "/")
	normalized.RawQuery = ""
	normalized.Fragment = ""
	return &HTTPDatabagClient{
		baseURL:    &normalized,
		adminToken: adminToken,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func (client *HTTPDatabagClient) Authenticate(ctx context.Context) error {
	var session string
	if err := client.request(ctx, http.MethodPut, "/admin/access", url.Values{
		"token": []string{client.adminToken},
	}, nil, &session); err != nil {
		return err
	}
	if session == "" {
		return fmt.Errorf("Databag returned an empty admin session")
	}
	client.session = session
	return nil
}

func (client *HTTPDatabagClient) Accounts(ctx context.Context) ([]DatabagAccount, error) {
	var accounts []DatabagAccount
	if err := client.request(ctx, http.MethodGet, "/admin/accounts", url.Values{
		"token": []string{client.session},
	}, nil, &accounts); err != nil {
		return nil, err
	}
	return accounts, nil
}

func (client *HTTPDatabagClient) CreateAccount(ctx context.Context, username string) (DatabagProfile, error) {
	password, err := randomPassword()
	if err != nil {
		return DatabagProfile{}, err
	}

	var createToken string
	if err := client.request(ctx, http.MethodPost, "/admin/accounts", url.Values{
		"token": []string{client.session},
	}, nil, &createToken); err != nil {
		return DatabagProfile{}, err
	}
	if createToken == "" {
		return DatabagProfile{}, fmt.Errorf("Databag returned an empty account-creation token")
	}

	var profile DatabagProfile
	if err := client.requestWithBasicAuth(ctx, http.MethodPost, "/account/profile", url.Values{
		"token": []string{createToken},
	}, nil, username, password, &profile); err != nil {
		return DatabagProfile{}, err
	}
	if profile.GUID == "" {
		return DatabagProfile{}, fmt.Errorf("Databag returned an account without a GUID")
	}
	return profile, nil
}

func (client *HTTPDatabagClient) SetDisabled(ctx context.Context, accountID uint32, disabled bool) error {
	body, err := json.Marshal(disabled)
	if err != nil {
		return fmt.Errorf("encode Databag account status: %w", err)
	}
	path := "/admin/accounts/" + strconv.FormatUint(uint64(accountID), 10) + "/status"
	return client.request(ctx, http.MethodPut, path, url.Values{
		"token": []string{client.session},
	}, body, nil)
}

func (client *HTTPDatabagClient) request(ctx context.Context, method string, path string, query url.Values, body []byte, output any) error {
	return client.requestWithBasicAuth(ctx, method, path, query, body, "", "", output)
}

func (client *HTTPDatabagClient) requestWithBasicAuth(ctx context.Context, method string, path string, query url.Values, body []byte, username string, password string, output any) error {
	endpoint := *client.baseURL
	endpoint.Path = endpoint.Path + path
	endpoint.RawQuery = query.Encode()

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), reader)
	if err != nil {
		return fmt.Errorf("build Databag request: %w", err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if username != "" || password != "" {
		credentials := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		request.Header.Set("Credentials", "Basic "+credentials)
	}

	response, err := client.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("call Databag: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return &DatabagAPIError{Method: method, Path: path, StatusCode: response.StatusCode}
	}
	if output == nil {
		return nil
	}
	if err := json.NewDecoder(response.Body).Decode(output); err != nil {
		return fmt.Errorf("decode Databag response: %w", err)
	}
	return nil
}

type DatabagAPIError struct {
	Method     string
	Path       string
	StatusCode int
}

func (err *DatabagAPIError) Error() string {
	return fmt.Sprintf("Databag %s %s failed with HTTP %d", err.Method, err.Path, err.StatusCode)
}

func randomPassword() (string, error) {
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return "", fmt.Errorf("generate Databag password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}
