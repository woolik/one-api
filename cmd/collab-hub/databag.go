package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const tokenTypeAgent = "agent"
const tokenTypeContact = "contact"

type DatabagClient interface {
	AppToken(ctx context.Context, accountID uint32) (string, error)
	ValidateAppToken(ctx context.Context, appToken string) error
	ProfileMessage(ctx context.Context, appToken string) (DatabagDataMessage, error)
	Cards(ctx context.Context, appToken string) ([]DatabagCard, error)
	AddCard(ctx context.Context, appToken string, message DatabagDataMessage) (DatabagCard, error)
	SetCardStatus(ctx context.Context, appToken, cardID, status, token string, revisions DatabagRevisions) error
	OpenMessage(ctx context.Context, appToken, cardID string) (DatabagDataMessage, error)
	DeliverOpenMessage(ctx context.Context, message DatabagDataMessage) (DatabagContactStatus, error)
	CardDetail(ctx context.Context, appToken, cardID string) (DatabagCardDetail, error)
	Channels(ctx context.Context, token, tokenType string) ([]DatabagChannel, error)
	CreateChannel(ctx context.Context, appToken, cardID, marker string) (DatabagChannel, error)
	Topics(ctx context.Context, token, tokenType, channelID string, sinceRevision int64) ([]DatabagTopic, int64, error)
	Topic(ctx context.Context, token, tokenType, channelID, topicID string) (DatabagTopic, error)
	CreateTopic(ctx context.Context, token, tokenType, channelID, payload string, confirm bool) (DatabagTopic, error)
	UploadBlock(ctx context.Context, token, tokenType, channelID, topicID, fileName string, content io.Reader, size int64) (DatabagAsset, error)
	SetTopicSubject(ctx context.Context, token, tokenType, channelID, topicID, payload string) error
	ConfirmTopic(ctx context.Context, token, tokenType, channelID, topicID string) error
	DownloadAsset(ctx context.Context, token, tokenType, channelID, topicID, assetID string) (*http.Response, error)
}

type HTTPDatabagClient struct {
	baseURL    *url.URL
	adminToken string
	httpClient *http.Client

	sessionMu     sync.Mutex
	session       string
	sessionExpiry time.Time

	tokenMu   sync.Mutex
	tokenTTL  time.Duration
	appTokens map[uint32]cachedToken
}

type cachedToken struct {
	token   string
	expires time.Time
}

func NewDatabagClient(baseURL *url.URL, adminToken string, httpClient *http.Client) (*HTTPDatabagClient, error) {
	if adminToken == "" {
		return nil, errors.New("Databag admin token must not be empty")
	}
	normalized := *baseURL
	normalized.Path = strings.TrimSuffix(normalized.Path, "/")
	normalized.RawQuery = ""
	normalized.Fragment = ""
	return &HTTPDatabagClient{
		baseURL:    &normalized,
		adminToken: adminToken,
		httpClient: httpClient,
		tokenTTL:   10 * time.Minute,
		appTokens:  map[uint32]cachedToken{},
	}, nil
}

func (client *HTTPDatabagClient) AppToken(ctx context.Context, accountID uint32) (string, error) {
	client.tokenMu.Lock()
	cached, found := client.appTokens[accountID]
	client.tokenMu.Unlock()
	if found && time.Now().Before(cached.expires) {
		return cached.token, nil
	}

	session, err := client.adminSession(ctx)
	if err != nil {
		return "", err
	}
	var resetToken string
	err = client.requestAdminAccountAuth(ctx, accountID, session, &resetToken)
	if isDatabagUnauthorized(err) {
		client.clearAdminSession()
		session, err = client.adminSession(ctx)
		if err != nil {
			return "", err
		}
		err = client.requestAdminAccountAuth(ctx, accountID, session, &resetToken)
	}
	if err != nil {
		return "", err
	}
	if resetToken == "" {
		return "", errors.New("Databag returned an empty reset token")
	}

	var login DatabagLoginAccess
	if err := client.request(ctx, http.MethodPut, "/account/access", url.Values{
		"token":      []string{resetToken},
		"appName":    []string{"Dongbuddy Collab Hub"},
		"appVersion": []string{"1"},
		"platform":   []string{"server"},
	}, []byte("[]"), &login); err != nil {
		return "", err
	}
	if login.AppToken == "" {
		return "", errors.New("Databag returned an empty app token")
	}

	client.tokenMu.Lock()
	client.appTokens[accountID] = cachedToken{token: login.AppToken, expires: time.Now().Add(client.tokenTTL)}
	client.tokenMu.Unlock()
	return login.AppToken, nil
}

func (client *HTTPDatabagClient) requestAdminAccountAuth(ctx context.Context, accountID uint32, session string, resetToken *string) error {
	path := "/admin/accounts/" + strconv.FormatUint(uint64(accountID), 10) + "/auth"
	return client.request(ctx, http.MethodPost, path, url.Values{"token": []string{session}}, nil, resetToken)
}

func isDatabagUnauthorized(err error) bool {
	var apiErr *DatabagAPIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized
}

func (client *HTTPDatabagClient) InvalidateAppToken(accountID uint32) {
	client.tokenMu.Lock()
	delete(client.appTokens, accountID)
	client.tokenMu.Unlock()
}

func (client *HTTPDatabagClient) ValidateAppToken(ctx context.Context, appToken string) error {
	if !strings.Contains(appToken, ".") {
		return errors.New("invalid app token format")
	}
	var status DatabagAccountStatus
	return client.request(ctx, http.MethodGet, "/account/status", tokenQuery(tokenTypeAgent, appToken), nil, &status)
}

func (client *HTTPDatabagClient) ProfileMessage(ctx context.Context, appToken string) (DatabagDataMessage, error) {
	var message DatabagDataMessage
	err := client.request(ctx, http.MethodGet, "/profile/message", tokenQuery(tokenTypeAgent, appToken), nil, &message)
	return message, err
}

func (client *HTTPDatabagClient) Cards(ctx context.Context, appToken string) ([]DatabagCard, error) {
	var cards []DatabagCard
	err := client.request(ctx, http.MethodGet, "/contact/cards", tokenQuery(tokenTypeAgent, appToken), nil, &cards)
	return cards, err
}

func (client *HTTPDatabagClient) AddCard(ctx context.Context, appToken string, message DatabagDataMessage) (DatabagCard, error) {
	body, err := json.Marshal(message)
	if err != nil {
		return DatabagCard{}, fmt.Errorf("encode Databag card message: %w", err)
	}
	var card DatabagCard
	err = client.request(ctx, http.MethodPost, "/contact/cards", tokenQuery(tokenTypeAgent, appToken), body, &card)
	return card, err
}

func (client *HTTPDatabagClient) SetCardStatus(ctx context.Context, appToken, cardID, status, token string, revisions DatabagRevisions) error {
	body, err := json.Marshal(status)
	if err != nil {
		return fmt.Errorf("encode Databag card status: %w", err)
	}
	query := tokenQuery(tokenTypeAgent, appToken)
	if token != "" {
		query.Set("token", token)
	}
	query.Set("viewRevision", strconv.FormatInt(revisions.View, 10))
	query.Set("articleRevision", strconv.FormatInt(revisions.Article, 10))
	query.Set("channelRevision", strconv.FormatInt(revisions.Channel, 10))
	query.Set("profileRevision", strconv.FormatInt(revisions.Profile, 10))
	path := "/contact/cards/" + url.PathEscape(cardID) + "/status"
	return client.request(ctx, http.MethodPut, path, query, body, nil)
}

func (client *HTTPDatabagClient) OpenMessage(ctx context.Context, appToken, cardID string) (DatabagDataMessage, error) {
	var message DatabagDataMessage
	path := "/contact/cards/" + url.PathEscape(cardID) + "/openMessage"
	err := client.request(ctx, http.MethodGet, path, tokenQuery(tokenTypeAgent, appToken), nil, &message)
	return message, err
}

func (client *HTTPDatabagClient) DeliverOpenMessage(ctx context.Context, message DatabagDataMessage) (DatabagContactStatus, error) {
	body, err := json.Marshal(message)
	if err != nil {
		return DatabagContactStatus{}, fmt.Errorf("encode Databag open message: %w", err)
	}
	var status DatabagContactStatus
	err = client.request(ctx, http.MethodPut, "/contact/openMessage", nil, body, &status)
	return status, err
}

func (client *HTTPDatabagClient) CardDetail(ctx context.Context, appToken, cardID string) (DatabagCardDetail, error) {
	var detail DatabagCardDetail
	path := "/contact/cards/" + url.PathEscape(cardID) + "/detail"
	err := client.request(ctx, http.MethodGet, path, tokenQuery(tokenTypeAgent, appToken), nil, &detail)
	return detail, err
}

func (client *HTTPDatabagClient) Channels(ctx context.Context, token, tokenType string) ([]DatabagChannel, error) {
	var channels []DatabagChannel
	query := tokenQuery(tokenType, token)
	query.Set("types", `["superbasic"]`)
	err := client.request(ctx, http.MethodGet, "/content/channels", query, nil, &channels)
	return channels, err
}

func (client *HTTPDatabagClient) CreateChannel(ctx context.Context, appToken, cardID, marker string) (DatabagChannel, error) {
	body, err := json.Marshal(DatabagChannelParams{
		DataType: "superbasic",
		Data:     marker,
		Cards:    []string{cardID},
	})
	if err != nil {
		return DatabagChannel{}, fmt.Errorf("encode Databag channel: %w", err)
	}
	var channel DatabagChannel
	err = client.request(ctx, http.MethodPost, "/content/channels", tokenQuery(tokenTypeAgent, appToken), body, &channel)
	return channel, err
}

func (client *HTTPDatabagClient) Topics(ctx context.Context, token, tokenType, channelID string, sinceRevision int64) ([]DatabagTopic, int64, error) {
	path := "/content/channels/" + url.PathEscape(channelID) + "/topics"
	query := tokenQuery(tokenType, token)
	if sinceRevision > 0 {
		query.Set("revision", strconv.FormatInt(sinceRevision, 10))
	}
	responseBody, headers, err := client.doRequest(ctx, http.MethodGet, path, query, nil, "application/json")
	if err != nil {
		return nil, 0, err
	}
	revision, err := parseTopicRevision(headers)
	if err != nil {
		return nil, 0, err
	}
	var topics []DatabagTopic
	if err := json.Unmarshal(responseBody, &topics); err != nil {
		return nil, 0, fmt.Errorf("decode Databag topics")
	}
	if sinceRevision <= 0 {
		return topics, revision, nil
	}
	for index, topic := range topics {
		if topic.Data != nil && topic.Data.TopicDetail != nil {
			continue
		}
		fullTopic, err := client.Topic(ctx, token, tokenType, channelID, topic.ID)
		if err != nil {
			var apiErr *DatabagAPIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				continue
			}
			return nil, 0, err
		}
		topics[index] = fullTopic
	}
	return topics, revision, nil
}

func (client *HTTPDatabagClient) Topic(ctx context.Context, token, tokenType, channelID, topicID string) (DatabagTopic, error) {
	var topic DatabagTopic
	path := "/content/channels/" + url.PathEscape(channelID) + "/topics/" + url.PathEscape(topicID) + "/detail"
	err := client.request(ctx, http.MethodGet, path, tokenQuery(tokenType, token), nil, &topic)
	return topic, err
}

func (client *HTTPDatabagClient) CreateTopic(ctx context.Context, token, tokenType, channelID, payload string, confirm bool) (DatabagTopic, error) {
	body, err := json.Marshal(DatabagSubject{DataType: "dongbuddy.message", Data: payload})
	if err != nil {
		return DatabagTopic{}, fmt.Errorf("encode Databag topic: %w", err)
	}
	query := tokenQuery(tokenType, token)
	if confirm {
		query.Set("confirm", "true")
	}
	var topic DatabagTopic
	path := "/content/channels/" + url.PathEscape(channelID) + "/topics"
	err = client.request(ctx, http.MethodPost, path, query, body, &topic)
	return topic, err
}

func (client *HTTPDatabagClient) UploadBlock(ctx context.Context, token, tokenType, channelID, topicID, fileName string, content io.Reader, size int64) (DatabagAsset, error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	fileWriter, err := writer.CreateFormFile("asset", fileName)
	if err != nil {
		return DatabagAsset{}, fmt.Errorf("build Databag upload: %w", err)
	}
	if _, err := io.Copy(fileWriter, content); err != nil {
		return DatabagAsset{}, fmt.Errorf("buffer Databag upload: %w", err)
	}
	if err := writer.Close(); err != nil {
		return DatabagAsset{}, fmt.Errorf("finish Databag upload: %w", err)
	}

	query := tokenQuery(tokenType, token)
	query.Set("body", "multipart")
	path := "/content/channels/" + url.PathEscape(channelID) + "/topics/" + url.PathEscape(topicID) + "/blocks"
	var asset DatabagAsset
	err = client.requestWithHeader(ctx, http.MethodPost, path, query, body.Bytes(), writer.FormDataContentType(), &asset)
	return asset, err
}

func (client *HTTPDatabagClient) SetTopicSubject(ctx context.Context, token, tokenType, channelID, topicID, payload string) error {
	body, err := json.Marshal(DatabagSubject{DataType: "dongbuddy.message", Data: payload})
	if err != nil {
		return fmt.Errorf("encode Databag topic subject: %w", err)
	}
	path := "/content/channels/" + url.PathEscape(channelID) + "/topics/" + url.PathEscape(topicID) + "/subject"
	return client.request(ctx, http.MethodPut, path, tokenQuery(tokenType, token), body, nil)
}

func (client *HTTPDatabagClient) ConfirmTopic(ctx context.Context, token, tokenType, channelID, topicID string) error {
	path := "/content/channels/" + url.PathEscape(channelID) + "/topics/" + url.PathEscape(topicID) + "/confirmed"
	return client.request(ctx, http.MethodPut, path, tokenQuery(tokenType, token), []byte(`"confirmed"`), nil)
}

func (client *HTTPDatabagClient) DownloadAsset(ctx context.Context, token, tokenType, channelID, topicID, assetID string) (*http.Response, error) {
	path := "/content/channels/" + url.PathEscape(channelID) + "/topics/" + url.PathEscape(topicID) + "/assets/" + url.PathEscape(assetID)
	endpoint := *client.baseURL
	endpoint.Path = endpoint.Path + path
	endpoint.RawQuery = tokenQuery(tokenType, token).Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build Databag download: %w", err)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return nil, &DatabagAPIError{Method: http.MethodGet, Path: path}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		status := response.StatusCode
		response.Body.Close()
		return nil, &DatabagAPIError{Method: http.MethodGet, Path: path, StatusCode: status}
	}
	return response, nil
}

func (client *HTTPDatabagClient) adminSession(ctx context.Context) (string, error) {
	client.sessionMu.Lock()
	defer client.sessionMu.Unlock()
	if client.session != "" && time.Now().Before(client.sessionExpiry) {
		return client.session, nil
	}
	var session string
	if err := client.request(ctx, http.MethodPut, "/admin/access", url.Values{"token": []string{client.adminToken}}, nil, &session); err != nil {
		return "", err
	}
	if session == "" {
		return "", errors.New("Databag returned an empty admin session")
	}
	client.session = session
	client.sessionExpiry = time.Now().Add(30 * time.Minute)
	return session, nil
}

func (client *HTTPDatabagClient) clearAdminSession() {
	client.sessionMu.Lock()
	defer client.sessionMu.Unlock()
	client.session = ""
	client.sessionExpiry = time.Time{}
}

func (client *HTTPDatabagClient) request(ctx context.Context, method, path string, query url.Values, body []byte, output any) error {
	return client.requestWithHeader(ctx, method, path, query, body, "application/json", output)
}

func (client *HTTPDatabagClient) requestWithHeader(ctx context.Context, method, path string, query url.Values, body []byte, contentType string, output any) error {
	responseBody, _, err := client.doRequest(ctx, method, path, query, body, contentType)
	if err != nil {
		return err
	}
	if output == nil {
		return nil
	}
	if err := json.Unmarshal(responseBody, output); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode Databag response")
	}
	return nil
}

func (client *HTTPDatabagClient) doRequest(ctx context.Context, method, path string, query url.Values, body []byte, contentType string) ([]byte, http.Header, error) {
	endpoint := *client.baseURL
	endpoint.Path = endpoint.Path + path
	endpoint.RawQuery = query.Encode()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), reader)
	if err != nil {
		return nil, nil, fmt.Errorf("build Databag request")
	}
	if body != nil && contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := client.httpClient.Do(request)
	if err != nil {
		return nil, nil, &DatabagAPIError{Method: method, Path: path}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, nil, &DatabagAPIError{Method: method, Path: path, StatusCode: response.StatusCode}
	}
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("read Databag response")
	}
	return responseBody, response.Header, nil
}

func parseTopicRevision(headers http.Header) (int64, error) {
	value := headers.Get("topic-revision")
	if value == "" {
		return 0, errors.New("Databag topic revision is unavailable")
	}
	revision, err := strconv.ParseInt(value, 10, 64)
	if err != nil || revision < 0 {
		return 0, errors.New("Databag topic revision is invalid")
	}
	return revision, nil
}

func tokenQuery(tokenType, token string) url.Values {
	return url.Values{tokenType: []string{token}}
}

type DatabagAPIError struct {
	Method     string
	Path       string
	StatusCode int
}

func (err *DatabagAPIError) Error() string {
	if err.StatusCode == 0 {
		return fmt.Sprintf("Databag request failed: %s %s", err.Method, err.Path)
	}
	return fmt.Sprintf("Databag request failed: %s %s status=%d", err.Method, err.Path, err.StatusCode)
}

func databagStatusCode(err error) int {
	var apiErr *DatabagAPIError
	if errors.As(err, &apiErr) && apiErr.StatusCode != 0 {
		return apiErr.StatusCode
	}
	return http.StatusBadGateway
}

type DatabagLoginAccess struct {
	GUID     string `json:"guid"`
	AppToken string `json:"appToken"`
}

type DatabagAccountStatus struct {
	Disabled bool `json:"disabled"`
}

type DatabagDataMessage struct {
	Message       string `json:"message"`
	KeyType       string `json:"keyType"`
	PublicKey     string `json:"publicKey"`
	Signature     string `json:"signature"`
	SignatureType string `json:"signatureType"`
}

type DatabagCard struct {
	ID       string           `json:"id"`
	Revision int64            `json:"revision"`
	Data     *DatabagCardData `json:"data,omitempty"`
}

type DatabagCardData struct {
	DetailRevision int64               `json:"detailRevision"`
	CardDetail     *DatabagCardDetail  `json:"cardDetail,omitempty"`
	CardProfile    *DatabagCardProfile `json:"cardProfile,omitempty"`
}

type DatabagCardDetail struct {
	Status string `json:"status"`
	Token  string `json:"token,omitempty"`
}

type DatabagCardProfile struct {
	GUID   string `json:"guid"`
	Handle string `json:"handle,omitempty"`
	Name   string `json:"name,omitempty"`
	Node   string `json:"node,omitempty"`
}

type DatabagContactStatus struct {
	Token           string `json:"token,omitempty"`
	Status          string `json:"status"`
	ViewRevision    int64  `json:"viewRevision"`
	ArticleRevision int64  `json:"articleRevision"`
	ChannelRevision int64  `json:"channelRevision"`
	ProfileRevision int64  `json:"profileRevision"`
}

type DatabagRevisions struct {
	View    int64
	Article int64
	Channel int64
	Profile int64
}

type DatabagChannelParams struct {
	DataType string   `json:"dataType"`
	Data     string   `json:"data"`
	Groups   []string `json:"groups"`
	Cards    []string `json:"cards"`
}

type DatabagChannel struct {
	ID       string              `json:"id"`
	Revision int64               `json:"revision"`
	Data     *DatabagChannelData `json:"data,omitempty"`
}

type DatabagChannelData struct {
	DetailRevision int64                  `json:"detailRevision"`
	TopicRevision  int64                  `json:"topicRevision"`
	ChannelDetail  *DatabagChannelDetail  `json:"channelDetail,omitempty"`
	ChannelSummary *DatabagChannelSummary `json:"channelSummary,omitempty"`
}

type DatabagChannelDetail struct {
	DataType string   `json:"dataType"`
	Data     string   `json:"data"`
	Members  []string `json:"members"`
}

type DatabagChannelSummary struct {
	LastTopic *DatabagTopicDetail `json:"lastTopic,omitempty"`
}

type DatabagTopic struct {
	ID       string            `json:"id"`
	Revision int64             `json:"revision"`
	Data     *DatabagTopicData `json:"data,omitempty"`
}

type DatabagTopicData struct {
	TopicDetail *DatabagTopicDetail `json:"topicDetail,omitempty"`
}

type DatabagTopicDetail struct {
	GUID      string `json:"guid"`
	DataType  string `json:"dataType"`
	Data      string `json:"data"`
	Created   int64  `json:"created"`
	Updated   int64  `json:"updated"`
	Status    string `json:"status"`
	Transform string `json:"transform,omitempty"`
}

type DatabagSubject struct {
	DataType string `json:"dataType"`
	Data     string `json:"data"`
}

type DatabagAsset struct {
	AssetID   string `json:"assetId"`
	Transform string `json:"transform,omitempty"`
	Status    string `json:"status,omitempty"`
}
