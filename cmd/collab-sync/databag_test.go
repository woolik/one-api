package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestHTTPDatabagClientAccountLifecycle(t *testing.T) {
	const adminToken = "admin-token"
	const sessionToken = "session-token"
	const createToken = "create-token"
	var statusByID = map[uint32]bool{}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.Method == http.MethodPut && request.URL.Path == "/admin/access":
			if request.URL.Query().Get("token") != adminToken {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			writeJSON(writer, sessionToken)

		case request.Method == http.MethodGet && request.URL.Path == "/admin/accounts":
			if request.URL.Query().Get("token") != sessionToken {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			writeJSON(writer, []DatabagAccount{
				{AccountID: 7, GUID: "guid-7", Handle: "oneapi-7", Disabled: statusByID[7]},
			})

		case request.Method == http.MethodPost && request.URL.Path == "/admin/accounts":
			if request.URL.Query().Get("token") != sessionToken {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			writeJSON(writer, createToken)

		case request.Method == http.MethodPost && request.URL.Path == "/account/profile":
			if request.URL.Query().Get("token") != createToken {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			credentialsHeader := request.Header.Get("Credentials")
			credentials, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(credentialsHeader, "Basic "))
			if err != nil {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			username, password, found := strings.Cut(string(credentials), ":")
			if !found || username != "oneapi-7" || len(password) < 32 {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			writeJSON(writer, DatabagProfile{GUID: "guid-7", Handle: username})

		case request.Method == http.MethodPut && request.URL.Path == "/admin/accounts/7/status":
			if request.URL.Query().Get("token") != sessionToken {
				writer.WriteHeader(http.StatusUnauthorized)
				return
			}
			var disabled bool
			if err := json.NewDecoder(request.Body).Decode(&disabled); err != nil {
				writer.WriteHeader(http.StatusBadRequest)
				return
			}
			statusByID[7] = disabled
			writer.WriteHeader(http.StatusOK)

		default:
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	baseURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse test URL: %v", err)
	}
	client, err := NewDatabagClient(baseURL, adminToken)
	if err != nil {
		t.Fatalf("NewDatabagClient() error = %v", err)
	}
	ctx := context.Background()
	if err := client.Authenticate(ctx); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}

	profile, err := client.CreateAccount(ctx, "oneapi-7")
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}
	if profile.GUID != "guid-7" {
		t.Fatalf("unexpected profile: %+v", profile)
	}
	accounts, err := client.Accounts(ctx)
	if err != nil {
		t.Fatalf("Accounts() error = %v", err)
	}
	if len(accounts) != 1 || accounts[0].AccountID != 7 {
		t.Fatalf("unexpected accounts: %+v", accounts)
	}
	if err := client.SetDisabled(ctx, 7, true); err != nil {
		t.Fatalf("SetDisabled() error = %v", err)
	}
	accounts, err = client.Accounts(ctx)
	if err != nil {
		t.Fatalf("Accounts() after status change error = %v", err)
	}
	if !accounts[0].Disabled {
		t.Fatal("account was not disabled")
	}
}

func TestDatabagAPIErrorOmitsQueryCredentials(t *testing.T) {
	err := &DatabagAPIError{Method: http.MethodPut, Path: "/admin/access", StatusCode: 401}
	message := err.Error()
	if strings.Contains(message, "token") || strings.Contains(message, "?") {
		t.Fatalf("error message may leak credentials: %s", message)
	}
}

func TestRandomPasswordIsGenerated(t *testing.T) {
	first, err := randomPassword()
	if err != nil {
		t.Fatalf("randomPassword() error = %v", err)
	}
	second, err := randomPassword()
	if err != nil {
		t.Fatalf("randomPassword() error = %v", err)
	}
	if first == second {
		t.Fatal("random passwords must not repeat")
	}
	if _, err := base64.RawURLEncoding.DecodeString(first); err != nil {
		t.Fatalf("password is not base64: %v", err)
	}
}

func writeJSON(writer http.ResponseWriter, value any) {
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(value)
}
