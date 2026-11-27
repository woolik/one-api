package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type dongbuddySyncEnvelope struct {
	Success bool `json:"success"`
	Data    struct {
		User struct {
			Id       int    `json:"id"`
			Username string `json:"username"`
			Group    string `json:"group"`
		} `json:"user"`
		AccessToken string `json:"accessToken"`
		ApiKey      string `json:"apiKey"`
	} `json:"data"`
}

func postDongbuddySync(t *testing.T, ticket string) (*httptest.ResponseRecorder, dongbuddySyncEnvelope) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/api/dongbuddy/sync-account", DongbuddySyncAccount)
	body, err := json.Marshal(map[string]string{"ticket": ticket})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/dongbuddy/sync-account", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var env dongbuddySyncEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode (body=%s): %v", rec.Body.String(), err)
	}
	return rec, env
}

func TestDongbuddySyncAccount_SamePhoneReturnsCanonicalCredentials(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)
	const phone = "+8613711112222"

	firstTicket := signDongbuddyLinkTicketAt(t, phone, vectorInstallId, "sync-first", time.Now().Unix())
	firstRec, first := postDongbuddySync(t, firstTicket)
	if firstRec.Code != http.StatusOK || !first.Success || first.Data.User.Username != "kb-11111111" {
		t.Fatalf("first sync failed: status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	if first.Data.AccessToken == "" || first.Data.ApiKey == "" {
		t.Fatal("first sync did not return credentials")
	}

	secondTicket := signDongbuddyLinkTicketAt(
		t,
		phone,
		"22222222-3333-4444-5555-666666666666",
		"sync-second",
		time.Now().Unix(),
	)
	secondRec, second := postDongbuddySync(t, secondTicket)
	if secondRec.Code != http.StatusOK || !second.Success || second.Data.User.Id != first.Data.User.Id {
		t.Fatalf("second sync must return canonical account: status=%d body=%s", secondRec.Code, secondRec.Body.String())
	}
	if second.Data.AccessToken != first.Data.AccessToken || second.Data.ApiKey != first.Data.ApiKey {
		t.Fatal("second sync changed canonical credentials")
	}
}
