package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const maxMessageBytes = 32 * 1024
const maxShareBytes = 100 * 1024 * 1024

type Config struct {
	Databag     DatabagClient
	Users       UserDirectory
	Roster      RosterDirectory
	State       *ConversationStore
	MappingPath string
}

type Server struct {
	databag     DatabagClient
	users       UserDirectory
	roster      RosterDirectory
	state       *ConversationStore
	mappingPath string
}

func NewServer(config Config) *Server {
	return &Server{
		databag:     config.Databag,
		users:       config.Users,
		roster:      config.Roster,
		state:       config.State,
		mappingPath: config.MappingPath,
	}
}

type syncStateFile struct {
	Version  int                     `json:"version"`
	Mappings map[int]syncMappingFile `json:"mappings"`
}

type syncMappingFile struct {
	OneAPIUserID     int       `json:"oneApiUserId"`
	OneAPIUsername   string    `json:"oneApiUsername"`
	DatabagAccountID uint32    `json:"databagAccountId"`
	DatabagGUID      string    `json:"databagGuid"`
	DatabagDisabled  bool      `json:"databagDisabled"`
	LastSyncedAt     time.Time `json:"lastSyncedAt"`
}

type Contact struct {
	UserID      int    `json:"userId"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Phone       string `json:"phone"`
}

type Conversation struct {
	ID              string    `json:"id"`
	OwnerUserID     int       `json:"ownerUserId"`
	RecipientUserID int       `json:"recipientUserId"`
	Title           string    `json:"title"`
	LastMessage     *Message  `json:"lastMessage,omitempty"`
	TopicRevision   int64     `json:"topicRevision"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

type Message struct {
	ID             string       `json:"id"`
	ConversationID string       `json:"conversationId"`
	SenderUserID   int          `json:"senderUserId"`
	SenderName     string       `json:"senderName"`
	Text           string       `json:"text"`
	Attachments    []Attachment `json:"attachments"`
	CreatedAt      time.Time    `json:"createdAt"`
}

type Attachment struct {
	AssetID   string `json:"assetId"`
	Name      string `json:"name"`
	SizeBytes int64  `json:"sizeBytes"`
}

type messagePayload struct {
	Text        string       `json:"text"`
	Attachments []Attachment `json:"attachments,omitempty"`
}

type sessionResponse struct {
	UserID      int    `json:"userId"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	DatabagGUID string `json:"databagGuid"`
	AppToken    string `json:"appToken"`
}

type appAuth struct {
	User     HubUser
	Mapping  syncMappingFile
	AppToken string
}

func (server *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", server.handleHealth)
	mux.HandleFunc("/collab/healthz", server.handleHealth)
	mux.HandleFunc("/collab/v1/session", server.requireMethod(http.MethodPost, server.handleSession))
	mux.HandleFunc("/collab/v1/contacts", server.requireMethod(http.MethodGet, server.authHandler(server.handleContacts)))
	mux.HandleFunc("/collab/v1/conversations", server.requireMethodDispatcher(server.authHandler(server.handleListConversations), server.authHandler(server.handleCreateConversation)))
	mux.HandleFunc("/collab/v1/conversations/", server.handleConversationRoutes)
	return server.logRequests(mux)
}

func (server *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (server *Server) requireMethod(method string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
			return
		}
		next(w, r)
	}
}

func (server *Server) requireMethodDispatcher(get, post http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			get(w, r)
		case http.MethodPost:
			post(w, r)
		default:
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		}
	}
}

func (server *Server) handleConversationRoutes(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/collab/v1/conversations/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		writeError(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	conversationID := parts[0]
	action := parts[1]
	if action == "messages" && len(parts) == 2 {
		switch r.Method {
		case http.MethodGet:
			server.authHandler(server.requireConversation(conversationID, server.handleMessages))(w, r)
		case http.MethodPost:
			server.authHandler(server.requireConversation(conversationID, server.handleSendMessage))(w, r)
		default:
			writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED")
		}
		return
	}
	if action == "share" && len(parts) == 2 && r.Method == http.MethodPost {
		server.authHandler(server.requireConversation(conversationID, server.handleShare))(w, r)
		return
	}
	if action == "assets" && len(parts) == 4 && r.Method == http.MethodGet {
		server.authHandler(server.requireConversation(conversationID, server.handleDownloadAsset(parts[2], parts[3])))(w, r)
		return
	}
	writeError(w, http.StatusNotFound, "NOT_FOUND")
}

func (server *Server) authHandler(next func(http.ResponseWriter, *http.Request, appAuth)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth, ok := server.authenticate(w, r)
		if !ok {
			return
		}
		next(w, r, auth)
	}
}

func (server *Server) requireConversation(conversationID string, next func(http.ResponseWriter, *http.Request, appAuth, ConversationRow)) func(http.ResponseWriter, *http.Request, appAuth) {
	return func(w http.ResponseWriter, r *http.Request, auth appAuth) {
		state, err := server.state.Load()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "STATE_UNAVAILABLE")
			return
		}
		conversation, found := state.Conversations[conversationID]
		if !found {
			writeError(w, http.StatusNotFound, "CONVERSATION_NOT_FOUND")
			return
		}
		if auth.User.ID != conversation.OwnerUserID && auth.User.ID != conversation.RecipientUserID {
			writeError(w, http.StatusForbidden, "NOT_CONVERSATION_MEMBER")
			return
		}
		next(w, r, auth, conversation)
	}
}

func (server *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	authorization := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))
	user, err := server.users.UserByAccessToken(r.Context(), authorization)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "INVALID_ACCESS_TOKEN")
		return
	}
	mapping, err := server.mappingForUser(user.ID)
	if err != nil {
		writeError(w, http.StatusConflict, "DATABAG_MAPPING_UNAVAILABLE")
		return
	}
	appToken, err := server.databag.AppToken(r.Context(), mapping.DatabagAccountID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "DATABAG_UNAVAILABLE")
		return
	}
	writeJSON(w, http.StatusOK, sessionResponse{
		UserID:      user.ID,
		Username:    user.Username,
		DisplayName: displayName(user),
		DatabagGUID: mapping.DatabagGUID,
		AppToken:    appToken,
	})
}

func (server *Server) handleContacts(w http.ResponseWriter, r *http.Request, auth appAuth) {
	users, err := server.users.EnabledUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "USER_DIRECTORY_UNAVAILABLE")
		return
	}
	rosterNames := map[string]string{}
	if server.roster != nil {
		rosterNames, err = server.roster.ContactNames(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "ROSTER_DIRECTORY_UNAVAILABLE")
			return
		}
	}
	contacts := make([]Contact, 0, len(users))
	for _, user := range users {
		if user.ID == auth.User.ID {
			continue
		}
		if _, err := server.mappingForUser(user.ID); err != nil {
			continue
		}
		contacts = append(contacts, Contact{
			UserID:      user.ID,
			Username:    user.Username,
			DisplayName: contactDisplayName(user, rosterNames),
			Phone:       user.Phone,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"contacts": contacts})
}

func (server *Server) handleListConversations(w http.ResponseWriter, r *http.Request, auth appAuth) {
	state, err := server.state.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STATE_UNAVAILABLE")
		return
	}
	conversations := make([]Conversation, 0)
	users := server.userLookup(r.Context())
	for _, row := range state.Conversations {
		if auth.User.ID != row.OwnerUserID && auth.User.ID != row.RecipientUserID {
			continue
		}
		conversation := Conversation{
			ID:              row.ID,
			OwnerUserID:     row.OwnerUserID,
			RecipientUserID: row.RecipientUserID,
			TopicRevision:   row.TopicRevision,
			UpdatedAt:       row.UpdatedAt,
		}
		if auth.User.ID == row.OwnerUserID {
			conversation.Title = users[row.RecipientUserID]
		} else {
			conversation.Title = users[row.OwnerUserID]
		}
		conversations = append(conversations, conversation)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"conversations": conversations,
		"currentUserId": auth.User.ID,
	})
}

func (server *Server) handleCreateConversation(w http.ResponseWriter, r *http.Request, auth appAuth) {
	var body struct {
		RecipientUserID int `json:"recipientUserId"`
	}
	if err := readJSON(w, r, &body, maxMessageBytes); err != nil {
		return
	}
	recipient, err := server.users.UserByID(r.Context(), body.RecipientUserID)
	if err != nil {
		writeError(w, http.StatusNotFound, "RECIPIENT_NOT_FOUND")
		return
	}
	if recipient.ID == auth.User.ID {
		writeError(w, http.StatusBadRequest, "SELF_CONVERSATION")
		return
	}

	ownerID := auth.User.ID
	recipientID := recipient.ID
	if recipientID < ownerID {
		ownerID, recipientID = recipientID, ownerID
	}
	ownerMapping, err := server.mappingForUser(ownerID)
	if err != nil {
		writeError(w, http.StatusConflict, "DATABAG_MAPPING_UNAVAILABLE")
		return
	}
	recipientMapping, err := server.mappingForUser(recipientID)
	if err != nil {
		writeError(w, http.StatusConflict, "DATABAG_MAPPING_UNAVAILABLE")
		return
	}

	ownerToken, recipientToken, err := server.pairTokens(r.Context(), auth, ownerMapping, recipientMapping)
	if err != nil {
		writeError(w, http.StatusBadGateway, "DATABAG_UNAVAILABLE")
		return
	}
	if err := server.ensureConnected(r.Context(), ownerToken, recipientToken, recipientMapping.DatabagGUID); err != nil {
		writeError(w, http.StatusBadGateway, "DATABAG_CONNECTION_FAILED")
		return
	}
	if err := server.ensureConnected(r.Context(), recipientToken, ownerToken, ownerMapping.DatabagGUID); err != nil {
		writeError(w, http.StatusBadGateway, "DATABAG_CONNECTION_FAILED")
		return
	}
	ownerCardID, err := server.cardForContact(r.Context(), ownerToken, recipientMapping.DatabagGUID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "DATABAG_CONNECTION_FAILED")
		return
	}

	state, err := server.state.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "STATE_UNAVAILABLE")
		return
	}
	conversationID := fmt.Sprintf("dm-%d-%d", ownerID, recipientID)
	row := state.Conversations[conversationID]
	channelID := row.ChannelID
	if channelID == "" {
		channelID, err = server.findOrCreateChannel(r.Context(), ownerToken, ownerCardID, recipientMapping.DatabagGUID, conversationID)
		if err != nil {
			writeError(w, http.StatusBadGateway, "DATABAG_CHANNEL_FAILED")
			return
		}
		now := time.Now().UTC()
		state.Conversations[conversationID] = ConversationRow{
			ID:                   conversationID,
			OwnerUserID:          ownerID,
			RecipientUserID:      recipientID,
			OwnerDatabagGUID:     ownerMapping.DatabagGUID,
			RecipientDatabagGUID: recipientMapping.DatabagGUID,
			ChannelID:            channelID,
			CreatedAt:            now,
			UpdatedAt:            now,
		}
		if err := server.state.Save(state); err != nil {
			writeError(w, http.StatusInternalServerError, "STATE_SAVE_FAILED")
			return
		}
		row = state.Conversations[conversationID]
	}

	users := server.userLookup(r.Context())
	title := users[recipientID]
	if auth.User.ID == recipientID {
		title = users[ownerID]
	}
	writeJSON(w, http.StatusOK, Conversation{
		ID:              row.ID,
		OwnerUserID:     row.OwnerUserID,
		RecipientUserID: row.RecipientUserID,
		Title:           title,
		UpdatedAt:       row.UpdatedAt,
	})
}

func (server *Server) handleMessages(w http.ResponseWriter, r *http.Request, auth appAuth, row ConversationRow) {
	sinceRevision := int64(0)
	if rawRevision := r.URL.Query().Get("revision"); rawRevision != "" {
		parsedRevision, err := strconv.ParseInt(rawRevision, 10, 64)
		if err != nil || parsedRevision < 0 {
			writeError(w, http.StatusBadRequest, "REVISION_INVALID")
			return
		}
		sinceRevision = parsedRevision
	}
	if sinceRevision > row.TopicRevision {
		sinceRevision = row.TopicRevision
	}
	token, tokenType, err := server.conversationAccess(r.Context(), auth, row)
	if err != nil {
		writeError(w, http.StatusBadGateway, "DATABAG_UNAVAILABLE")
		return
	}
	topics, revision, err := server.databag.Topics(r.Context(), token, tokenType, row.ChannelID, sinceRevision)
	if err != nil {
		writeError(w, databagStatusCode(err), "DATABAG_UNAVAILABLE")
		return
	}
	server.saveTopicRevision(row.ID, revision)
	users := server.userLookup(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"messages": normalizeMessages(row, topics, users),
		"revision": revision,
	})
}

func (server *Server) handleSendMessage(w http.ResponseWriter, r *http.Request, auth appAuth, row ConversationRow) {
	var body messagePayload
	if err := readJSON(w, r, &body, maxMessageBytes); err != nil {
		return
	}
	if len([]rune(body.Text)) > 10000 {
		writeError(w, http.StatusRequestEntityTooLarge, "MESSAGE_TOO_LARGE")
		return
	}
	token, tokenType, err := server.conversationAccess(r.Context(), auth, row)
	if err != nil {
		writeError(w, http.StatusBadGateway, "DATABAG_UNAVAILABLE")
		return
	}
	payload, _ := json.Marshal(body)
	topic, err := server.databag.CreateTopic(r.Context(), token, tokenType, row.ChannelID, string(payload), true)
	if err != nil {
		writeError(w, databagStatusCode(err), "DATABAG_UNAVAILABLE")
		return
	}
	server.saveTopicRevision(row.ID, topic.Revision)
	server.touchConversation(row.ID)
	users := server.userLookup(r.Context())
	message := Message{
		ID:             topic.ID,
		ConversationID: row.ID,
		SenderUserID:   auth.User.ID,
		SenderName:     displayName(auth.User),
		Text:           body.Text,
		Attachments:    body.Attachments,
		CreatedAt:      time.Now().UTC(),
	}
	if users[auth.User.ID] != "" {
		message.SenderName = users[auth.User.ID]
	}
	writeJSON(w, http.StatusOK, message)
}

func (server *Server) handleShare(w http.ResponseWriter, r *http.Request, auth appAuth, row ConversationRow) {
	r.Body = http.MaxBytesReader(w, r.Body, maxShareBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_SHARE")
		return
	}
	note := strings.TrimSpace(r.FormValue("note"))
	if len([]rune(note)) > 4000 {
		writeError(w, http.StatusRequestEntityTooLarge, "SHARE_NOTE_TOO_LARGE")
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "SHARE_FILE_REQUIRED")
		return
	}
	defer file.Close()
	if header.Size > maxShareBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "SHARE_FILE_TOO_LARGE")
		return
	}
	fileName := filepath.Base(header.Filename)
	if fileName == "" || fileName == "." || fileName == "/" {
		writeError(w, http.StatusBadRequest, "SHARE_FILE_NAME_INVALID")
		return
	}

	token, tokenType, err := server.conversationAccess(r.Context(), auth, row)
	if err != nil {
		writeError(w, http.StatusBadGateway, "DATABAG_UNAVAILABLE")
		return
	}
	topic, err := server.databag.CreateTopic(r.Context(), token, tokenType, row.ChannelID, "{}", false)
	if err != nil {
		writeError(w, databagStatusCode(err), "DATABAG_UNAVAILABLE")
		return
	}
	asset, err := server.databag.UploadBlock(r.Context(), token, tokenType, row.ChannelID, topic.ID, fileName, file, header.Size)
	if err != nil {
		writeError(w, databagStatusCode(err), "DATABAG_UPLOAD_FAILED")
		return
	}
	payload, _ := json.Marshal(messagePayload{
		Text: note,
		Attachments: []Attachment{{
			AssetID:   asset.AssetID,
			Name:      fileName,
			SizeBytes: header.Size,
		}},
	})
	if err := server.databag.SetTopicSubject(r.Context(), token, tokenType, row.ChannelID, topic.ID, string(payload)); err != nil {
		writeError(w, databagStatusCode(err), "DATABAG_UPLOAD_FAILED")
		return
	}
	if err := server.databag.ConfirmTopic(r.Context(), token, tokenType, row.ChannelID, topic.ID); err != nil {
		writeError(w, databagStatusCode(err), "DATABAG_UPLOAD_FAILED")
		return
	}
	server.saveTopicRevision(row.ID, topic.Revision)
	server.touchConversation(row.ID)
	users := server.userLookup(r.Context())
	message := Message{
		ID:             topic.ID,
		ConversationID: row.ID,
		SenderUserID:   auth.User.ID,
		Text:           note,
		Attachments: []Attachment{{
			AssetID:   asset.AssetID,
			Name:      fileName,
			SizeBytes: header.Size,
		}},
		CreatedAt: time.Now().UTC(),
	}
	if users[auth.User.ID] != "" {
		message.SenderName = users[auth.User.ID]
	} else {
		message.SenderName = displayName(auth.User)
	}
	writeJSON(w, http.StatusOK, message)
}

func (server *Server) handleDownloadAsset(topicID, assetID string) func(http.ResponseWriter, *http.Request, appAuth, ConversationRow) {
	return func(w http.ResponseWriter, r *http.Request, auth appAuth, row ConversationRow) {
		token, tokenType, err := server.conversationAccess(r.Context(), auth, row)
		if err != nil {
			writeError(w, http.StatusBadGateway, "DATABAG_UNAVAILABLE")
			return
		}
		response, err := server.databag.DownloadAsset(r.Context(), token, tokenType, row.ChannelID, topicID, assetID)
		if err != nil {
			writeError(w, databagStatusCode(err), "DATABAG_UNAVAILABLE")
			return
		}
		defer response.Body.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, response.Body)
	}
}

func (server *Server) authenticate(w http.ResponseWriter, r *http.Request) (appAuth, bool) {
	appToken := bearerToken(r)
	guid, _, valid := strings.Cut(appToken, ".")
	if !valid || guid == "" {
		writeError(w, http.StatusUnauthorized, "INVALID_APP_TOKEN")
		return appAuth{}, false
	}
	mapping, err := server.mappingForGUID(guid)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "INVALID_APP_TOKEN")
		return appAuth{}, false
	}
	user, err := server.users.UserByID(r.Context(), mapping.OneAPIUserID)
	if err != nil {
		writeError(w, http.StatusForbidden, "ACCOUNT_DISABLED")
		return appAuth{}, false
	}
	if user.Status != userStatusEnabled || mapping.DatabagDisabled {
		if invalidator, ok := server.databag.(interface{ InvalidateAppToken(uint32) }); ok {
			invalidator.InvalidateAppToken(mapping.DatabagAccountID)
		}
		writeError(w, http.StatusGone, "ACCOUNT_DISABLED")
		return appAuth{}, false
	}
	if err := server.databag.ValidateAppToken(r.Context(), appToken); err != nil {
		writeError(w, http.StatusUnauthorized, "INVALID_APP_TOKEN")
		return appAuth{}, false
	}
	return appAuth{User: user, Mapping: mapping, AppToken: appToken}, true
}

func (server *Server) mappingForUser(userID int) (syncMappingFile, error) {
	state, err := server.loadMappings()
	if err != nil {
		return syncMappingFile{}, err
	}
	mapping, found := state.Mappings[userID]
	if !found || mapping.DatabagAccountID == 0 || mapping.DatabagGUID == "" || mapping.DatabagDisabled {
		return syncMappingFile{}, errors.New("mapping unavailable")
	}
	return mapping, nil
}

func (server *Server) mappingForGUID(guid string) (syncMappingFile, error) {
	state, err := server.loadMappings()
	if err != nil {
		return syncMappingFile{}, err
	}
	for _, mapping := range state.Mappings {
		if mapping.DatabagGUID == guid {
			return mapping, nil
		}
	}
	return syncMappingFile{}, errors.New("mapping unavailable")
}

func (server *Server) loadMappings() (*syncStateFile, error) {
	file, err := os.Open(server.mappingPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var state syncStateFile
	if err := json.NewDecoder(file).Decode(&state); err != nil {
		return nil, err
	}
	if state.Mappings == nil {
		state.Mappings = map[int]syncMappingFile{}
	}
	return &state, nil
}

func (server *Server) pairTokens(ctx context.Context, auth appAuth, owner, recipient syncMappingFile) (string, string, error) {
	ownerToken, err := server.tokenForMapping(ctx, auth, owner)
	if err != nil {
		return "", "", err
	}
	recipientToken, err := server.tokenForMapping(ctx, auth, recipient)
	if err != nil {
		return "", "", err
	}
	return ownerToken, recipientToken, nil
}

func (server *Server) tokenForMapping(ctx context.Context, auth appAuth, mapping syncMappingFile) (string, error) {
	if auth.Mapping.DatabagAccountID == mapping.DatabagAccountID {
		return auth.AppToken, nil
	}
	return server.databag.AppToken(ctx, mapping.DatabagAccountID)
}

func (server *Server) ensureConnected(ctx context.Context, localToken, remoteToken, remoteGUID string) error {
	message, err := server.databag.ProfileMessage(ctx, remoteToken)
	if err != nil {
		return err
	}
	cardID, err := server.cardForContact(ctx, localToken, remoteGUID)
	if err != nil {
		_, err = server.databag.AddCard(ctx, localToken, message)
		if err != nil {
			return err
		}
		cardID, err = server.cardForContact(ctx, localToken, remoteGUID)
		if err != nil {
			return err
		}
	}
	detail, err := server.databag.CardDetail(ctx, localToken, cardID)
	if err != nil {
		return err
	}
	if detail.Status == "connected" {
		return nil
	}
	if err := server.databag.SetCardStatus(ctx, localToken, cardID, "connecting", "", DatabagRevisions{}); err != nil {
		return err
	}
	openMessage, err := server.databag.OpenMessage(ctx, localToken, cardID)
	if err != nil {
		return err
	}
	status, err := server.databag.DeliverOpenMessage(ctx, openMessage)
	if err != nil {
		return err
	}
	if err := server.databag.SetCardStatus(ctx, localToken, cardID, "connected", status.Token, DatabagRevisions{
		View:    status.ViewRevision,
		Article: status.ArticleRevision,
		Channel: status.ChannelRevision,
		Profile: status.ProfileRevision,
	}); err != nil {
		return err
	}
	return nil
}

func (server *Server) cardForContact(ctx context.Context, appToken, guid string) (string, error) {
	cards, err := server.databag.Cards(ctx, appToken)
	if err != nil {
		return "", err
	}
	for _, card := range cards {
		if card.Data != nil && card.Data.CardProfile != nil && card.Data.CardProfile.GUID == guid {
			return card.ID, nil
		}
	}
	return "", errors.New("card not found")
}

func (server *Server) findOrCreateChannel(ctx context.Context, ownerToken, cardID, recipientGUID, conversationID string) (string, error) {
	channels, err := server.databag.Channels(ctx, ownerToken, tokenTypeAgent)
	if err != nil {
		return "", err
	}
	marker, _ := json.Marshal(map[string]any{"kind": "dongbuddy-direct", "conversationId": conversationID})
	for _, channel := range channels {
		if channel.Data == nil || channel.Data.ChannelDetail == nil {
			continue
		}
		detail := channel.Data.ChannelDetail
		if detail.DataType != "superbasic" || !strings.Contains(detail.Data, conversationID) {
			continue
		}
		for _, member := range detail.Members {
			if member == recipientGUID {
				return channel.ID, nil
			}
		}
	}
	channel, err := server.databag.CreateChannel(ctx, ownerToken, cardID, string(marker))
	if err != nil {
		return "", err
	}
	return channel.ID, nil
}

func (server *Server) conversationAccess(ctx context.Context, auth appAuth, row ConversationRow) (string, string, error) {
	if auth.User.ID == row.OwnerUserID {
		return auth.AppToken, tokenTypeAgent, nil
	}
	if _, err := server.mappingForUser(row.OwnerUserID); err != nil {
		return "", "", err
	}
	cardID, err := server.cardForContact(ctx, auth.AppToken, row.OwnerDatabagGUID)
	if err != nil {
		return "", "", err
	}
	detail, err := server.databag.CardDetail(ctx, auth.AppToken, cardID)
	if err != nil {
		return "", "", err
	}
	if detail.Token == "" {
		return "", "", errors.New("contact token unavailable")
	}
	return row.OwnerDatabagGUID + "." + detail.Token, tokenTypeContact, nil
}

func (server *Server) touchConversation(conversationID string) {
	state, err := server.state.Load()
	if err != nil {
		return
	}
	if row, found := state.Conversations[conversationID]; found {
		row.UpdatedAt = time.Now().UTC()
		state.Conversations[conversationID] = row
		_ = server.state.Save(state)
	}
}

func (server *Server) saveTopicRevision(conversationID string, revision int64) {
	if revision <= 0 {
		return
	}
	state, err := server.state.Load()
	if err != nil {
		return
	}
	row, found := state.Conversations[conversationID]
	if !found || row.TopicRevision >= revision {
		return
	}
	row.TopicRevision = revision
	state.Conversations[conversationID] = row
	_ = server.state.Save(state)
}

func (server *Server) userLookup(ctx context.Context) map[int]string {
	users := map[int]string{}
	list, err := server.users.EnabledUsers(ctx)
	if err != nil {
		return users
	}
	for _, user := range list {
		users[user.ID] = displayName(user)
	}
	return users
}

func normalizeMessages(row ConversationRow, topics []DatabagTopic, users map[int]string) []Message {
	messages := make([]Message, 0, len(topics))
	for _, topic := range topics {
		if topic.Data == nil || topic.Data.TopicDetail == nil || topic.Data.TopicDetail.DataType != "dongbuddy.message" {
			continue
		}
		detail := topic.Data.TopicDetail
		var payload messagePayload
		if err := json.Unmarshal([]byte(detail.Data), &payload); err != nil {
			payload.Text = detail.Data
		}
		senderID := row.RecipientUserID
		if detail.GUID == row.OwnerDatabagGUID {
			senderID = row.OwnerUserID
		}
		messages = append(messages, Message{
			ID:             topic.ID,
			ConversationID: row.ID,
			SenderUserID:   senderID,
			SenderName:     users[senderID],
			Text:           payload.Text,
			Attachments:    payload.Attachments,
			CreatedAt:      time.Unix(detail.Created, 0).UTC(),
		})
	}
	return messages
}

func bearerToken(r *http.Request) string {
	return strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer"))
}

func displayName(user HubUser) string {
	if strings.TrimSpace(user.DisplayName) != "" {
		return strings.TrimSpace(user.DisplayName)
	}
	return user.Username
}

func contactDisplayName(user HubUser, rosterNames map[string]string) string {
	username := strings.TrimSpace(strings.ToLower(user.Username))
	if name := rosterNames[username]; name != "" {
		return name
	}
	if name := rosterNames[user.Phone]; name != "" {
		return name
	}
	return displayName(user)
}

func readJSON(w http.ResponseWriter, r *http.Request, output any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(output); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST")
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func (server *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder := statusRecorder{ResponseWriter: w, status: http.StatusOK}
		started := time.Now()
		next.ServeHTTP(&recorder, r)
		log.Printf("collab-hub method=%s path=%s status=%d duration_ms=%d", r.Method, r.URL.Path, recorder.status, time.Since(started).Milliseconds())
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (recorder *statusRecorder) WriteHeader(status int) {
	recorder.status = status
	recorder.ResponseWriter.WriteHeader(status)
}
