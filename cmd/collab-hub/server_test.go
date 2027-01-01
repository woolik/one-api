package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeUsers struct {
	users map[int]HubUser
}

func (directory fakeUsers) UserByAccessToken(_ context.Context, token string) (HubUser, error) {
	for _, user := range directory.users {
		if token == "one-api-"+user.Username {
			return user, nil
		}
	}
	return HubUser{}, os.ErrNotExist
}

func (directory fakeUsers) UserByID(_ context.Context, userID int) (HubUser, error) {
	user, found := directory.users[userID]
	if !found {
		return HubUser{}, os.ErrNotExist
	}
	return user, nil
}

func (directory fakeUsers) EnabledUsers(_ context.Context) ([]HubUser, error) {
	users := make([]HubUser, 0, len(directory.users))
	for _, user := range directory.users {
		if user.Status == userStatusEnabled {
			users = append(users, user)
		}
	}
	return users, nil
}

type fakeDatabag struct {
	tokens      map[uint32]string
	cards       map[string][]DatabagCard
	cardDetails map[string]DatabagCardDetail
	topics      map[string][]DatabagTopic
	revisions   map[string]int64
}

type fakeRoster struct {
	names map[string]string
}

func (roster fakeRoster) ContactNames(context.Context) (map[string]string, error) {
	return roster.names, nil
}

func (client fakeDatabag) AppToken(_ context.Context, accountID uint32) (string, error) {
	return client.tokens[accountID], nil
}

func (client fakeDatabag) ValidateAppToken(_ context.Context, _ string) error { return nil }
func (client fakeDatabag) ProfileMessage(_ context.Context, _ string) (DatabagDataMessage, error) {
	return DatabagDataMessage{}, nil
}
func (client fakeDatabag) Cards(_ context.Context, appToken string) ([]DatabagCard, error) {
	if client.cards == nil {
		return nil, nil
	}
	return client.cards[appToken], nil
}
func (client fakeDatabag) AddCard(_ context.Context, _ string, _ DatabagDataMessage) (DatabagCard, error) {
	return DatabagCard{}, nil
}
func (client fakeDatabag) SetCardStatus(_ context.Context, _, _, _, _ string, _ DatabagRevisions) error {
	return nil
}
func (client fakeDatabag) OpenMessage(_ context.Context, _, _ string) (DatabagDataMessage, error) {
	return DatabagDataMessage{}, nil
}
func (client fakeDatabag) DeliverOpenMessage(_ context.Context, _ DatabagDataMessage) (DatabagContactStatus, error) {
	return DatabagContactStatus{}, nil
}
func (client fakeDatabag) CardDetail(_ context.Context, _ string, cardID string) (DatabagCardDetail, error) {
	if client.cardDetails == nil {
		return DatabagCardDetail{}, nil
	}
	return client.cardDetails[cardID], nil
}
func (client fakeDatabag) Channels(_ context.Context, _, _ string) ([]DatabagChannel, error) {
	return nil, nil
}
func (client fakeDatabag) CreateChannel(_ context.Context, _, _, _ string) (DatabagChannel, error) {
	return DatabagChannel{ID: "channel"}, nil
}
func (client fakeDatabag) Topics(_ context.Context, _, _, channelID string, sinceRevision int64) ([]DatabagTopic, int64, error) {
	revision := int64(12)
	if client.revisions != nil {
		revision = client.revisions[channelID]
	}
	if sinceRevision >= revision {
		return nil, revision, nil
	}
	topics := []DatabagTopic{{
		ID:       "topic",
		Revision: revision,
		Data: &DatabagTopicData{TopicDetail: &DatabagTopicDetail{
			GUID:     "guid-1",
			DataType: "dongbuddy.message",
			Data:     `{"text":"hello"}`,
			Created:  time.Now().Unix(),
		}},
	}}
	if client.topics != nil {
		topics = client.topics[channelID]
	}
	return topics, revision, nil
}

func (client fakeDatabag) Topic(_ context.Context, _, _, channelID, _ string) (DatabagTopic, error) {
	if client.topics == nil {
		return DatabagTopic{}, os.ErrNotExist
	}
	for _, topic := range client.topics[channelID] {
		if topic.ID == "topic" {
			return topic, nil
		}
	}
	return DatabagTopic{}, os.ErrNotExist
}
func (client fakeDatabag) CreateTopic(_ context.Context, _, _, _, _ string, _ bool) (DatabagTopic, error) {
	return DatabagTopic{ID: "topic"}, nil
}
func (client fakeDatabag) UploadBlock(_ context.Context, _, _, _, _, _ string, _ io.Reader, _ int64) (DatabagAsset, error) {
	return DatabagAsset{AssetID: "asset"}, nil
}
func (client fakeDatabag) SetTopicSubject(_ context.Context, _, _, _, _, _ string) error {
	return nil
}
func (client fakeDatabag) ConfirmTopic(_ context.Context, _, _, _, _ string) error {
	return nil
}
func (client fakeDatabag) DownloadAsset(_ context.Context, _, _, _, _, _ string) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(nil))}, nil
}

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	users := fakeUsers{users: map[int]HubUser{
		1: {ID: 1, Username: "alice", DisplayName: "Alice", Phone: "+8613800000001", Status: userStatusEnabled},
		2: {ID: 2, Username: "bob", DisplayName: "Bob", Phone: "+8613800000002", Status: userStatusEnabled},
		3: {ID: 3, Username: "carol", DisplayName: "Carol", Phone: "+8613800000003", Status: userStatusEnabled},
	}}
	mappings := syncStateFile{Version: 1, Mappings: map[int]syncMappingFile{
		1: {OneAPIUserID: 1, DatabagAccountID: 101, DatabagGUID: "guid-1"},
		2: {OneAPIUserID: 2, DatabagAccountID: 102, DatabagGUID: "guid-2"},
		3: {OneAPIUserID: 3, DatabagAccountID: 103, DatabagGUID: "guid-3"},
	}}
	mappingPath := filepath.Join(dir, "mapping.json")
	mappingJSON, _ := json.Marshal(mappings)
	if err := os.WriteFile(mappingPath, mappingJSON, 0600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "conversations.json")
	state, err := OpenConversationStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	loaded, _ := state.Load()
	loaded.Conversations["dm-1-2"] = ConversationRow{
		ID:                   "dm-1-2",
		OwnerUserID:          1,
		RecipientUserID:      2,
		OwnerDatabagGUID:     "guid-1",
		RecipientDatabagGUID: "guid-2",
		ChannelID:            "channel",
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := state.Save(loaded); err != nil {
		t.Fatal(err)
	}
	databag := fakeDatabag{
		tokens:      map[uint32]string{101: "guid-1.access", 102: "guid-2.access", 103: "guid-3.access"},
		cards:       map[string][]DatabagCard{},
		cardDetails: map[string]DatabagCardDetail{},
	}
	return NewServer(Config{
		Databag: databag,
		Users:   users,
		Roster: fakeRoster{names: map[string]string{
			"bob":            "李四",
			"+8613800000003": "王五",
		}},
		State:       state,
		MappingPath: mappingPath,
	}), statePath
}

func TestRecipientConversationAccessUsesOwnerGuidAndOwnerCardToken(t *testing.T) {
	server, _ := newTestServer(t)
	databag, ok := server.databag.(fakeDatabag)
	if !ok {
		t.Fatal("test server did not use fakeDatabag")
	}
	databag.cards["guid-2.access"] = []DatabagCard{{
		ID:   "owner-card",
		Data: &DatabagCardData{CardProfile: &DatabagCardProfile{GUID: "guid-1"}},
	}}
	databag.cardDetails["owner-card"] = DatabagCardDetail{Token: "owner-card-token"}

	auth := appAuth{
		User:     HubUser{ID: 2, Username: "bob", Status: userStatusEnabled},
		Mapping:  syncMappingFile{OneAPIUserID: 2, DatabagAccountID: 102, DatabagGUID: "guid-2"},
		AppToken: "guid-2.access",
	}
	row := ConversationRow{
		OwnerUserID:          1,
		OwnerDatabagGUID:     "guid-1",
		RecipientUserID:      2,
		RecipientDatabagGUID: "guid-2",
	}

	token, tokenType, err := server.conversationAccess(context.Background(), auth, row)
	if err != nil {
		t.Fatal(err)
	}
	if token != "guid-1.owner-card-token" || tokenType != tokenTypeContact {
		t.Fatalf("token = %q type = %q; want guid-1.owner-card-token and %q", token, tokenType, tokenTypeContact)
	}
}

func TestContactsUseRosterNameAndPhone(t *testing.T) {
	server, _ := newTestServer(t)
	request := httptest.NewRequest(http.MethodGet, "/collab/v1/contacts", nil)
	request.Header.Set("Authorization", "Bearer guid-1.access")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", response.Code, response.Body.String())
	}

	var payload struct {
		Contacts []Contact `json:"contacts"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	byID := map[int]Contact{}
	for _, contact := range payload.Contacts {
		byID[contact.UserID] = contact
	}
	if byID[2].DisplayName != "李四" || byID[2].Phone != "+8613800000002" {
		t.Fatalf("username-bound contact = %+v", byID[2])
	}
	if byID[3].DisplayName != "王五" || byID[3].Phone != "+8613800000003" {
		t.Fatalf("phone-bound contact = %+v", byID[3])
	}
}

func TestConversationMembershipIsCheckedOnEveryCall(t *testing.T) {
	server, _ := newTestServer(t)
	handler := server.Handler()

	request := httptest.NewRequest(http.MethodGet, "/collab/v1/conversations/dm-1-2/messages", nil)
	request.Header.Set("Authorization", "Bearer guid-1.access")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("member status = %d body = %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/collab/v1/conversations/dm-1-2/messages", nil)
	request.Header.Set("Authorization", "Bearer guid-3.access")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("non-member status = %d, want 403", response.Code)
	}
}

func TestConversationListAndMessagesUseTopicRevision(t *testing.T) {
	server, _ := newTestServer(t)
	handler := server.Handler()

	request := httptest.NewRequest(http.MethodGet, "/collab/v1/conversations/dm-1-2/messages", nil)
	request.Header.Set("Authorization", "Bearer guid-1.access")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("full message status = %d body = %s", response.Code, response.Body.String())
	}
	var fullPayload struct {
		Messages []Message `json:"messages"`
		Revision int64     `json:"revision"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &fullPayload); err != nil {
		t.Fatal(err)
	}
	if len(fullPayload.Messages) != 1 || fullPayload.Revision != 12 {
		t.Fatalf("full payload = %+v", fullPayload)
	}

	request = httptest.NewRequest(http.MethodGet, "/collab/v1/conversations/dm-1-2/messages?revision=12", nil)
	request.Header.Set("Authorization", "Bearer guid-1.access")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("incremental status = %d body = %s", response.Code, response.Body.String())
	}
	var incrementalPayload struct {
		Messages []Message `json:"messages"`
		Revision int64     `json:"revision"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &incrementalPayload); err != nil {
		t.Fatal(err)
	}
	if len(incrementalPayload.Messages) != 0 || incrementalPayload.Revision != 12 {
		t.Fatalf("incremental payload = %+v", incrementalPayload)
	}

	request = httptest.NewRequest(http.MethodGet, "/collab/v1/conversations", nil)
	request.Header.Set("Authorization", "Bearer guid-1.access")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("conversation status = %d body = %s", response.Code, response.Body.String())
	}
	var conversationPayload struct {
		Conversations []Conversation `json:"conversations"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &conversationPayload); err != nil {
		t.Fatal(err)
	}
	if len(conversationPayload.Conversations) != 1 || conversationPayload.Conversations[0].TopicRevision != 12 {
		t.Fatalf("conversation payload = %+v", conversationPayload)
	}
}

func TestRequestLogsOmitTokens(t *testing.T) {
	server, _ := newTestServer(t)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	request := httptest.NewRequest(http.MethodGet, "/collab/v1/conversations/dm-1-2/messages?agent=secret-agent-token", nil)
	request.Header.Set("Authorization", "Bearer guid-1.secret-access")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)

	output := logs.String()
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	if bytes.Contains(logs.Bytes(), []byte("secret-agent-token")) || bytes.Contains(logs.Bytes(), []byte("secret-access")) {
		t.Fatalf("log leaked a token: %s", output)
	}
}

func TestHealthzIsAvailableBehindNginxPrefix(t *testing.T) {
	server, _ := newTestServer(t)
	handler := server.Handler()

	request := httptest.NewRequest(http.MethodGet, "/collab/healthz", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ok":true`) {
		t.Fatalf("prefixed health status = %d body = %s", response.Code, response.Body.String())
	}
}

func TestDisabledUserCannotExchangeSession(t *testing.T) {
	server, _ := newTestServer(t)
	request := httptest.NewRequest(http.MethodPost, "/collab/v1/session", nil)
	request.Header.Set("Authorization", "Bearer one-api-disabled")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
}
