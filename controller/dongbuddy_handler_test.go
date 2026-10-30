package controller

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/songquanpeng/one-api/common/config"
	"github.com/songquanpeng/one-api/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// Shared cross-repo vector phone (same value as the locked literals in
// dongbuddy_test.go). Tickets here are freshly signed per test with unique
// nonces because the package-level nonce store survives across test cases.
const testVectorPhone = "+8613711112222"

// bareFixtureKey is a realistic production-shaped Token.Key: 48 alphanumeric
// chars, stored BARE (no "sk-" prefix). The "sk-" prefix is a client-side
// transport convention that middleware.TokenAuth TrimPrefix()es before lookup;
// storing it in the char(48) Key column would both overflow the column and
// produce a credential that can never authenticate. Fixtures must never use a
// "sk-..." value because that shape is impossible in production.
const bareFixtureKey = "abcdefghij0123456789ABCDEFGHIJ0123456789abcdEFGH"

// setupDongbuddyHandlerTestDB builds a dedicated in-memory database and
// reassigns the model package-global DB (Go tests cannot import the model
// package's own setup). gorm's logger is discarded so the expected
// "record not found" of negative cases does not pollute a green run.
// No test in this file may call t.Parallel() because of the global DB and the
// package-level nonce store.
func setupDongbuddyHandlerTestDB(t *testing.T) {
	t.Helper()
	// Save the package-global DB so cleanup can restore it: leaving model.DB
	// pointing at a closed connection would dangle for any later test that
	// reads it before re-setup (Minor #5).
	oldDB := model.DB
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatalf("open in-memory db: %v", err)
	}
	// "file::memory:" hands every NEW connection its own database, so pin the
	// pool to a single connection (same latent-flake guard as model tests).
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get sql.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	if err := db.AutoMigrate(&model.User{}, &model.Token{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	model.DB = db
	// Clear the process-level phone rate-limit store. Like the nonce store it
	// survives across tests, but phone values legitimately REPEAT across tests
	// (testVectorPhone), so the unique-value hygiene cannot apply here; a
	// per-setup reset keeps each test's quota deterministic.
	dongbuddyPhoneMu.Lock()
	dongbuddyPhoneHits = make(map[string][]int64)
	dongbuddyPhoneMu.Unlock()
	t.Cleanup(func() {
		_ = sqlDB.Close()
		model.DB = oldDB
	})
}

// setDongbuddySecrets points the recover config at the shared test secret and
// restores the previous values on cleanup.
func setDongbuddySecrets(t *testing.T) {
	t.Helper()
	oldCur, oldPrev := config.DongbuddyRecoverSecret, config.DongbuddyRecoverSecretPrevious
	config.DongbuddyRecoverSecret = testRecoverSecret
	config.DongbuddyRecoverSecretPrevious = ""
	t.Cleanup(func() {
		config.DongbuddyRecoverSecret = oldCur
		config.DongbuddyRecoverSecretPrevious = oldPrev
	})
}

// signDongbuddyTestTicket mints a fresh valid ticket using the exact same
// HMAC construction as verifyDongbuddyTicket (crypto/hmac +
// base64.RawURLEncoding, HMAC over the payloadSegment string bytes,
// exp = iat + 90).
func signDongbuddyTestTicket(t *testing.T, phone string, nonce string) string {
	t.Helper()
	return signDongbuddyTestTicketAt(t, phone, nonce, time.Now().Unix())
}

// signDongbuddyTestTicketAt signs against an explicit iat so tests that freeze
// the handler clock (dongbuddyNowUnix seam) can keep ticket iat/exp aligned
// with the frozen now instead of the wall clock.
func signDongbuddyTestTicketAt(t *testing.T, phone string, nonce string, iat int64) string {
	t.Helper()
	payload := struct {
		Phone     string `json:"phone"`
		InstallId string `json:"installId"`
		Nonce     string `json:"nonce"`
		Iat       int64  `json:"iat"`
		Exp       int64  `json:"exp"`
	}{Phone: phone, InstallId: "11111111-2222-3333-4444-555555555555", Nonce: nonce, Iat: iat, Exp: iat + 90}
	payloadJson, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	payloadSegment := base64.RawURLEncoding.EncodeToString(payloadJson)
	mac := hmac.New(sha256.New, []byte(testRecoverSecret))
	mac.Write([]byte(payloadSegment))
	return payloadSegment + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// recoverEnvelope mirrors the one-api {success, message?, data?} wire shape
// with the data fields locked against the kunbuddy-ultra client plan.
type recoverEnvelope struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    struct {
		Found bool `json:"found"`
		User  struct {
			Id       int    `json:"id"`
			Username string `json:"username"`
			Group    string `json:"group"`
		} `json:"user"`
		AccessToken string `json:"accessToken"`
		ApiKey      string `json:"apiKey"`
	} `json:"data"`
}

// postDongbuddyRecover drives the bare handler (no rate-limit middleware) via
// gin httptest and decodes the envelope.
func postDongbuddyRecover(t *testing.T, ticket string) (*httptest.ResponseRecorder, recoverEnvelope) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/api/dongbuddy/recover", DongbuddyRecover)
	body, err := json.Marshal(map[string]string{"ticket": ticket})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/dongbuddy/recover", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var env recoverEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope (body=%s): %v", rec.Body.String(), err)
	}
	return rec, env
}

// fixtureRecoverUser creates a user via DB.Create (bypassing User.Insert,
// which would force-generate AccessToken/AffCode). AccessToken and AffCode
// carry schema-level unique indexes: every fixture row needs distinct values.
func fixtureRecoverUser(t *testing.T, username string, phone string, accessToken string, status int) *model.User {
	t.Helper()
	user := model.User{
		Username:    username,
		DisplayName: phone,
		Password:    "hashed-" + username,
		AccessToken: accessToken,
		AffCode:     "aff-" + username,
		Status:      status,
		Group:       "default",
	}
	if err := model.DB.Create(&user).Error; err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	return &user
}

func fixtureRecoverToken(t *testing.T, userId int, key string, status int, expiredTime int64) {
	t.Helper()
	now := time.Now().Unix()
	token := model.Token{
		UserId:         userId,
		Name:           "kunbuddy-default",
		Key:            key,
		Status:         status,
		CreatedTime:    now,
		AccessedTime:   now,
		ExpiredTime:    expiredTime,
		UnlimitedQuota: true,
	}
	if err := model.DB.Create(&token).Error; err != nil {
		t.Fatalf("create token %s: %v", key, err)
	}
}

func TestDongbuddyRecover_NoSecret_503(t *testing.T) {
	oldCur, oldPrev := config.DongbuddyRecoverSecret, config.DongbuddyRecoverSecretPrevious
	config.DongbuddyRecoverSecret = ""
	config.DongbuddyRecoverSecretPrevious = ""
	t.Cleanup(func() {
		config.DongbuddyRecoverSecret = oldCur
		config.DongbuddyRecoverSecretPrevious = oldPrev
	})

	rec, env := postDongbuddyRecover(t, "does-not-matter")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if env.Success {
		t.Error("success = true, want false")
	}
	if env.Message != "dongbuddy recover not configured" {
		t.Errorf("message = %q, want %q", env.Message, "dongbuddy recover not configured")
	}
}

func TestDongbuddyRecover_BadTicket_401(t *testing.T) {
	setDongbuddySecrets(t)

	rec, env := postDongbuddyRecover(t, "garbage")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if env.Success {
		t.Error("success = true, want false")
	}
	if env.Message != "invalid ticket" {
		t.Errorf("message = %q, want %q", env.Message, "invalid ticket")
	}
}

func TestDongbuddyRecover_UnknownPhone_FoundFalse(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	ticket := signDongbuddyTestTicket(t, "+8619900001111", "handler-nonce-unknown-phone")
	rec, env := postDongbuddyRecover(t, ticket)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !env.Success {
		t.Fatalf("success = false, want true (message=%q)", env.Message)
	}
	if env.Data.Found {
		t.Error("found = true, want false for unknown phone")
	}
	// found:false must be a bare flag — no credential fields leak into it.
	if strings.Contains(rec.Body.String(), "accessToken") || strings.Contains(rec.Body.String(), "apiKey") {
		t.Errorf("found:false body must not carry credential fields, got %s", rec.Body.String())
	}
}

func TestDongbuddyRecover_HappyPath(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	// AccessToken empty on purpose: verifies the EnsureUserAccessToken fallback.
	user := fixtureRecoverUser(t, "kb-aaaaaaaa", testVectorPhone, "", model.UserStatusEnabled)
	fixtureRecoverToken(t, user.Id, bareFixtureKey, model.TokenStatusEnabled, -1)

	ticket := signDongbuddyTestTicket(t, testVectorPhone, "handler-nonce-happy")
	rec, env := postDongbuddyRecover(t, ticket)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !env.Success {
		t.Fatalf("success = false, want true (message=%q)", env.Message)
	}
	if !env.Data.Found {
		t.Fatal("found = false, want true")
	}
	if env.Data.User.Id != user.Id {
		t.Errorf("user.id = %d, want %d", env.Data.User.Id, user.Id)
	}
	if env.Data.User.Username != "kb-aaaaaaaa" {
		t.Errorf("user.username = %q, want %q", env.Data.User.Username, "kb-aaaaaaaa")
	}
	if env.Data.User.Group != "default" {
		t.Errorf("user.group = %q, want %q", env.Data.User.Group, "default")
	}
	// INV-1: the existing key must come back verbatim, never rotated. The
	// response apiKey must equal the stored Token.Key byte-for-byte (Critical #1:
	// the stored key is BARE, so the response is bare too — no "sk-" added).
	if env.Data.ApiKey != bareFixtureKey {
		t.Errorf("apiKey = %q, want existing bare key %q verbatim (INV-1: no rotation)", env.Data.ApiKey, bareFixtureKey)
	}
	var storedToken model.Token
	if err := model.DB.Where("user_id = ? AND name = ?", user.Id, "kunbuddy-default").First(&storedToken).Error; err != nil {
		t.Fatalf("reload stored token: %v", err)
	}
	if env.Data.ApiKey != storedToken.Key {
		t.Errorf("apiKey = %q, want byte-for-byte equal to stored Token.Key %q", env.Data.ApiKey, storedToken.Key)
	}
	if env.Data.AccessToken == "" {
		t.Fatal("accessToken = empty, want the EnsureUserAccessToken-generated value")
	}
	// The generated access token must be persisted, not just returned.
	var reloaded model.User
	if err := model.DB.First(&reloaded, user.Id).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if reloaded.AccessToken != env.Data.AccessToken {
		t.Errorf("persisted access_token = %q, want returned %q", reloaded.AccessToken, env.Data.AccessToken)
	}
	// INV-4 / appended requirement F: the password hash must never be
	// serialized into the response.
	if strings.Contains(rec.Body.String(), "password") {
		t.Errorf("response must not contain password field, got %s", rec.Body.String())
	}
}

func TestDongbuddyRecover_Replay401(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	ticket := signDongbuddyTestTicket(t, "+8619900001111", "handler-nonce-replay")
	if rec, env := postDongbuddyRecover(t, ticket); rec.Code != http.StatusOK || env.Data.Found {
		t.Fatalf("first submit: status=%d found=%v, want 200/false", rec.Code, env.Data.Found)
	}
	// Second submit of the SAME ticket: nonce is single-use → 401.
	rec, env := postDongbuddyRecover(t, ticket)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("replay status = %d, want 401", rec.Code)
	}
	if env.Message != "invalid ticket" {
		t.Errorf("replay message = %q, want %q", env.Message, "invalid ticket")
	}
}

// Appended requirement A: LIKE 'kb-%' is case-insensitive and registration is
// open, so a squatted non-hex username must be rejected server-side by the
// exact client-shared regex ^kb-[0-9a-f]{8}$ → found:false.
func TestDongbuddyRecover_SquattedUsername_FoundFalse(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	user := fixtureRecoverUser(t, "kb-ZZZZZZZZ", testVectorPhone, "at-squatted", model.UserStatusEnabled)
	fixtureRecoverToken(t, user.Id, bareFixtureKey, model.TokenStatusEnabled, -1)

	ticket := signDongbuddyTestTicket(t, testVectorPhone, "handler-nonce-squat")
	rec, env := postDongbuddyRecover(t, ticket)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !env.Success || env.Data.Found {
		t.Fatalf("success=%v found=%v, want true/false for squatted username", env.Success, env.Data.Found)
	}
	if strings.Contains(rec.Body.String(), bareFixtureKey) {
		t.Errorf("squatted account must not leak its key, got %s", rec.Body.String())
	}
}

// Appended requirement B: a disabled account must not be adoptable → found:false.
func TestDongbuddyRecover_DisabledUser_FoundFalse(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	user := fixtureRecoverUser(t, "kb-bbbbbbbb", testVectorPhone, "at-disabled-user", model.UserStatusDisabled)
	fixtureRecoverToken(t, user.Id, bareFixtureKey, model.TokenStatusEnabled, -1)

	ticket := signDongbuddyTestTicket(t, testVectorPhone, "handler-nonce-disabled-user")
	rec, env := postDongbuddyRecover(t, ticket)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !env.Success || env.Data.Found {
		t.Fatalf("success=%v found=%v, want true/false for disabled user", env.Success, env.Data.Found)
	}
	if strings.Contains(rec.Body.String(), bareFixtureKey) {
		t.Errorf("disabled account must not leak its key, got %s", rec.Body.String())
	}
}

// Appended requirement C: a disabled token counts as missing → a fresh key is
// minted; INV-1 is kept because the dead row is untouched, not rotated.
// Critical #1: the freshly minted key must be BARE (no "sk-" prefix), else it
// overflows the char(48) column and can never authenticate via TokenAuth.
func TestDongbuddyRecover_DisabledToken_Reminted(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	user := fixtureRecoverUser(t, "kb-cccccccc", testVectorPhone, "at-disabled-token", model.UserStatusEnabled)
	fixtureRecoverToken(t, user.Id, bareFixtureKey, model.TokenStatusDisabled, -1)

	ticket := signDongbuddyTestTicket(t, testVectorPhone, "handler-nonce-disabled-token")
	rec, env := postDongbuddyRecover(t, ticket)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	if !env.Success || !env.Data.Found {
		t.Fatalf("success=%v found=%v, want true/true", env.Success, env.Data.Found)
	}
	// The minted key must be a bare key: no "sk-" prefix, non-empty, and not the
	// disabled fixture value.
	if strings.HasPrefix(env.Data.ApiKey, "sk-") {
		t.Errorf("apiKey = %q, want a BARE minted key (no sk- prefix)", env.Data.ApiKey)
	}
	if env.Data.ApiKey == "" {
		t.Error("apiKey = empty, want a freshly minted bare key")
	}
	if env.Data.ApiKey == bareFixtureKey {
		t.Errorf("apiKey = %q, want a fresh key, not the disabled fixture value", env.Data.ApiKey)
	}
	// The disabled row must remain untouched (minting never invalidates or
	// mutates a held credential, INV-1).
	var old model.Token
	if err := model.DB.Where("`key` = ?", bareFixtureKey).First(&old).Error; err != nil {
		t.Fatalf("old disabled token row: %v", err)
	}
	if old.Status != model.TokenStatusDisabled {
		t.Errorf("old token status = %d, want still disabled %d", old.Status, model.TokenStatusDisabled)
	}
}

// Important #3 (convergence): once recover mints a fresh live row for a dead
// kunbuddy-default, the NEXT recover must re-read that live row (live-first
// ordering in GetUserTokenByName) instead of minting yet another row. Without
// convergence every recover returns a different apiKey and grows the table,
// forcing the client to re-adopt forever.
func TestDongbuddyRecover_ConvergesAfterRemint(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	user := fixtureRecoverUser(t, "kb-dddddddd", testVectorPhone, "at-converge", model.UserStatusEnabled)
	// A single dead (disabled) kunbuddy-default row: the first recover must mint.
	fixtureRecoverToken(t, user.Id, bareFixtureKey, model.TokenStatusDisabled, -1)

	// First recover → mints a fresh bare key.
	ticket1 := signDongbuddyTestTicket(t, testVectorPhone, "handler-nonce-converge-1")
	rec1, env1 := postDongbuddyRecover(t, ticket1)
	if rec1.Code != http.StatusOK || !env1.Data.Found {
		t.Fatalf("first recover: status=%d found=%v, want 200/true (body=%s)", rec1.Code, env1.Data.Found, rec1.Body.String())
	}
	firstKey := env1.Data.ApiKey
	if strings.HasPrefix(firstKey, "sk-") || firstKey == "" || firstKey == bareFixtureKey {
		t.Fatalf("first minted apiKey = %q, want a fresh bare key (not sk-prefixed, not the dead fixture)", firstKey)
	}
	var countAfterFirst int64
	if err := model.DB.Model(&model.Token{}).Where("user_id = ?", user.Id).Count(&countAfterFirst).Error; err != nil {
		t.Fatalf("count after first: %v", err)
	}

	// Second recover (NEW nonce, same phone) → must converge on the live row.
	ticket2 := signDongbuddyTestTicket(t, testVectorPhone, "handler-nonce-converge-2")
	rec2, env2 := postDongbuddyRecover(t, ticket2)
	if rec2.Code != http.StatusOK || !env2.Data.Found {
		t.Fatalf("second recover: status=%d found=%v, want 200/true (body=%s)", rec2.Code, env2.Data.Found, rec2.Body.String())
	}
	if env2.Data.ApiKey != firstKey {
		t.Errorf("second apiKey = %q, want SAME as first %q (must converge, not re-mint)", env2.Data.ApiKey, firstKey)
	}
	var countAfterSecond int64
	if err := model.DB.Model(&model.Token{}).Where("user_id = ?", user.Id).Count(&countAfterSecond).Error; err != nil {
		t.Fatalf("count after second: %v", err)
	}
	if countAfterSecond != countAfterFirst {
		t.Errorf("token rows grew from %d to %d; second recover must not mint again", countAfterFirst, countAfterSecond)
	}
}

// Final-review Important #2 (spec §6 dual-dimension rate limit): the route's
// CriticalRateLimit is per-IP only; the handler adds a per-phone in-process
// gate (5 per 1200s window). Pins: unauthenticated requests consume NO quota
// (checkpoint sits after verify+nonce), the 6th authenticated call gets the
// SAME uniform 401 body as a ticket failure (deliberately no new oracle),
// other phones are unaffected, and the quota recovers once the window rolls
// over (dongbuddyNowUnix seam stands in for wall-clock passage).
func TestDongbuddyRecover_PhoneRateLimit(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	now := time.Now().Unix()
	oldNow := dongbuddyNowUnix
	dongbuddyNowUnix = func() int64 { return now }
	t.Cleanup(func() { dongbuddyNowUnix = oldNow })

	const phone = "+8613755550001"

	// Garbage ticket: 401 from verify, must not touch the phone counter.
	if rec, _ := postDongbuddyRecover(t, "garbage"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("garbage ticket: status = %d, want 401", rec.Code)
	}

	// No user rows in this DB: every authenticated recover answers
	// found:false, which keeps the loop cheap while still consuming quota.
	for i := 0; i < dongbuddyPhoneRateLimit; i++ {
		ticket := signDongbuddyTestTicketAt(t, phone, fmt.Sprintf("handler-nonce-ratelimit-%d", i), now)
		rec, env := postDongbuddyRecover(t, ticket)
		if rec.Code != http.StatusOK || env.Data.Found {
			t.Fatalf("call %d: status=%d found=%v, want 200/false (body=%s)", i+1, rec.Code, env.Data.Found, rec.Body.String())
		}
	}

	// 6th authenticated call inside the window → uniform 401, byte-identical
	// message to a ticket failure.
	over := signDongbuddyTestTicketAt(t, phone, "handler-nonce-ratelimit-over", now)
	rec, env := postDongbuddyRecover(t, over)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("over-limit status = %d, want 401", rec.Code)
	}
	if env.Success || env.Message != "invalid ticket" {
		t.Errorf("over-limit body = success:%v message:%q, want false/\"invalid ticket\" (uniform, no oracle)", env.Success, env.Message)
	}

	// A different phone keeps its own quota.
	other := signDongbuddyTestTicketAt(t, "+8613755550002", "handler-nonce-ratelimit-other", now)
	if rec, _ := postDongbuddyRecover(t, other); rec.Code != http.StatusOK {
		t.Fatalf("other phone status = %d, want 200", rec.Code)
	}

	// After the window rolls over, the throttled phone recovers.
	now += dongbuddyPhoneRateWindowSeconds + 1
	after := signDongbuddyTestTicketAt(t, phone, "handler-nonce-ratelimit-after", now)
	if rec, _ := postDongbuddyRecover(t, after); rec.Code != http.StatusOK {
		t.Fatalf("post-window status = %d, want 200", rec.Code)
	}
}

// Final-review Important #3 (shape gate must fall through): a squatted
// illegal-shape kb- row holding the SMALLER Id must not permanently shadow
// the canonical account — the traversal skips it and still returns the
// canonical row's credentials (pre-fix: single-row lookup → found:false
// forever, i.e. registration-squatting DoS).
func TestDongbuddyRecover_SquatDoesNotShadowCanonical(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	squat := fixtureRecoverUser(t, "kb-ZZZZZZZZ", testVectorPhone, "at-squat-shadow", model.UserStatusEnabled)
	canon := fixtureRecoverUser(t, "kb-aaaaaaaa", testVectorPhone, "at-canonical", model.UserStatusEnabled)
	fixtureRecoverToken(t, canon.Id, bareFixtureKey, model.TokenStatusEnabled, -1)
	if squat.Id >= canon.Id {
		t.Fatalf("fixture invariant broken: squat.Id=%d must be < canon.Id=%d", squat.Id, canon.Id)
	}

	ticket := signDongbuddyTestTicket(t, testVectorPhone, "handler-nonce-squat-shadow")
	rec, env := postDongbuddyRecover(t, ticket)
	if rec.Code != http.StatusOK || !env.Data.Found {
		t.Fatalf("status=%d found=%v, want 200/true (canonical must survive the squat shadow, body=%s)", rec.Code, env.Data.Found, rec.Body.String())
	}
	if env.Data.User.Id != canon.Id || env.Data.User.Username != "kb-aaaaaaaa" {
		t.Errorf("user = %d/%q, want canonical %d/kb-aaaaaaaa", env.Data.User.Id, env.Data.User.Username, canon.Id)
	}
	if env.Data.ApiKey != bareFixtureKey {
		t.Errorf("apiKey = %q, want the canonical account's key %q", env.Data.ApiKey, bareFixtureKey)
	}
}

// Final-review Important #3 (status gate must NOT fall through): a disabled
// earlier candidate stops the traversal immediately — an admin ban must never
// be bypassed by skipping to a later canonical row. Only shape-illegal rows
// may be skipped.
func TestDongbuddyRecover_DisabledDoesNotFallThrough(t *testing.T) {
	setupDongbuddyHandlerTestDB(t)
	setDongbuddySecrets(t)

	disabled := fixtureRecoverUser(t, "kb-bbbbbbbb", testVectorPhone, "at-disabled-first", model.UserStatusDisabled)
	canon := fixtureRecoverUser(t, "kb-aaaaaaaa", testVectorPhone, "at-canon-second", model.UserStatusEnabled)
	fixtureRecoverToken(t, canon.Id, bareFixtureKey, model.TokenStatusEnabled, -1)
	if disabled.Id >= canon.Id {
		t.Fatalf("fixture invariant broken: disabled.Id=%d must be < canon.Id=%d", disabled.Id, canon.Id)
	}

	ticket := signDongbuddyTestTicket(t, testVectorPhone, "handler-nonce-disabled-nofallthrough")
	rec, env := postDongbuddyRecover(t, ticket)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if !env.Success || env.Data.Found {
		t.Fatalf("success=%v found=%v, want true/false: a disabled earlier candidate must stop traversal (ban respected)", env.Success, env.Data.Found)
	}
	if strings.Contains(rec.Body.String(), bareFixtureKey) {
		t.Errorf("later canonical account must not leak its key past the disabled stop, got %s", rec.Body.String())
	}
}
