package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestAppTokenRefreshesInvalidatedAdminSession(t *testing.T) {
	adminAccessCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case http.MethodPut + " /admin/access":
			adminAccessCount++
			if r.URL.Query().Get("token") != "admin-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode("fresh-session")
		case http.MethodPost + " /admin/accounts/101/auth":
			if r.URL.Query().Get("token") == "stale-session" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.Query().Get("token") != "fresh-session" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode("reset-token")
		case http.MethodPut + " /account/access":
			if r.URL.Query().Get("token") != "reset-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(DatabagLoginAccess{AppToken: "app-token"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewDatabagClient(parsedURL, "admin-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.session = "stale-session"
	client.sessionExpiry = time.Now().Add(time.Minute)

	token, err := client.AppToken(context.Background(), 101)
	if err != nil {
		t.Fatal(err)
	}
	if token != "app-token" {
		t.Fatalf("token = %q, want app-token", token)
	}
	if adminAccessCount != 1 {
		t.Fatalf("admin access count = %d, want 1", adminAccessCount)
	}
}

func TestTopicsFetchesFullTopicAfterRevisionChange(t *testing.T) {
	topicDetail := DatabagTopicDetail{
		GUID:     "guid",
		DataType: "dongbuddy.message",
		Data:     `{"text":"hello"}`,
	}
	fullTopic := DatabagTopic{
		ID:       "topic",
		Revision: 12,
		Data:     &DatabagTopicData{TopicDetail: &topicDetail},
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("topic-revision", "12")
		switch r.Method + " " + r.URL.Path {
		case http.MethodGet + " /content/channels/channel/topics":
			if r.URL.Query().Get("revision") == "11" {
				_ = json.NewEncoder(w).Encode([]DatabagTopic{{ID: "topic", Revision: 12}})
				return
			}
			_ = json.NewEncoder(w).Encode([]DatabagTopic{fullTopic})
		case http.MethodGet + " /content/channels/channel/topics/topic/detail":
			_ = json.NewEncoder(w).Encode(fullTopic)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	parsedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewDatabagClient(parsedURL, "admin-token", server.Client())
	if err != nil {
		t.Fatal(err)
	}

	topics, revision, err := client.Topics(context.Background(), "agent-token", tokenTypeAgent, "channel", 11)
	if err != nil {
		t.Fatal(err)
	}
	if revision != 12 || len(topics) != 1 || topics[0].Data == nil || topics[0].Data.TopicDetail == nil ||
		topics[0].Data.TopicDetail.GUID != topicDetail.GUID || topics[0].Data.TopicDetail.Data != topicDetail.Data {
		t.Fatalf("revision = %d topics = %+v", revision, topics)
	}
}
