package controller

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/songquanpeng/one-api/common/config"
	"github.com/songquanpeng/one-api/common/helper"
	"github.com/songquanpeng/one-api/common/logger"
	"github.com/songquanpeng/one-api/common/random"
	"github.com/songquanpeng/one-api/model"
)

// DongbuddyTicketPayload is the trust root of the cross-device phone token
// sync feature. The wire format is locked byte-for-byte with the
// kunbuddy-ultra TypeScript client:
//
//	ticket = base64url(payloadJson) + "." + base64url(hmac-sha256(secret, payloadSegment))
//
// Both segments use unpadded base64url (Go: base64.RawURLEncoding). Field
// names and order in payloadJson are fixed: phone, installId, nonce, iat,
// exp, with exp = iat + 90.
type DongbuddyTicketPayload struct {
	Phone     string `json:"phone"`
	InstallId string `json:"installId"`
	Nonce     string `json:"nonce"`
	Iat       int64  `json:"iat"`
	Exp       int64  `json:"exp"`
}

// dongbuddyMaxTicketLifetimeSeconds is the defense-in-depth cap on
// exp - iat. The client contract fixes exp = iat + 90; the nonce replay
// guard's sweep window (dongbuddyNonceTTLSeconds) is sized as 2x that
// lifetime. A secret holder signing an over-long ticket would outlive the
// nonce sweep window and could replay it after the nonce entry is gone, so
// any lifetime beyond the contracted cap is rejected outright.
const dongbuddyMaxTicketLifetimeSeconds = int64(90)

// verifyDongbuddyTicket checks the HMAC signature and expiry of a ticket.
// secrets is [current, previous] for key rotation; empty entries are skipped.
// nowUnix is injected by the caller — this function never reads the wall clock.
func verifyDongbuddyTicket(ticket string, secrets []string, nowUnix int64) (*DongbuddyTicketPayload, error) {
	parts := strings.SplitN(ticket, ".", 2)
	if len(parts) != 2 {
		return nil, errors.New("dongbuddy ticket: malformed, expected two dot-separated segments")
	}
	payloadSegment, sigSegment := parts[0], parts[1]

	sig, err := base64.RawURLEncoding.DecodeString(sigSegment)
	if err != nil {
		return nil, fmt.Errorf("dongbuddy ticket: bad signature encoding: %w", err)
	}
	payloadJson, err := base64.RawURLEncoding.DecodeString(payloadSegment)
	if err != nil {
		return nil, fmt.Errorf("dongbuddy ticket: bad payload encoding: %w", err)
	}

	// The HMAC input is the string bytes of payloadSegment (aligned with the
	// TS client's crypto.createHmac("sha256", secret).update(payloadSegment)).
	matched := false
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(payloadSegment))
		if hmac.Equal(sig, mac.Sum(nil)) {
			matched = true
			break
		}
	}
	if !matched {
		return nil, errors.New("dongbuddy ticket: signature mismatch")
	}

	var payload DongbuddyTicketPayload
	if err := json.Unmarshal(payloadJson, &payload); err != nil {
		return nil, fmt.Errorf("dongbuddy ticket: bad payload json: %w", err)
	}
	// Lifetime cap (see dongbuddyMaxTicketLifetimeSeconds): reject over-long
	// tickets even while they are still within their expiry window.
	if payload.Exp-payload.Iat > dongbuddyMaxTicketLifetimeSeconds {
		return nil, errors.New("dongbuddy ticket: lifetime exceeds 90s")
	}
	if payload.Exp <= nowUnix {
		return nil, errors.New("dongbuddy ticket: expired")
	}
	return &payload, nil
}

// Nonce replay guard: in-memory map of nonce -> expiry timestamp.
// TTL is 180s = 2x the 90s ticket lifetime, so a nonce outlives any ticket
// that could carry it. Single-process deployment (token-hub), so no shared
// store is needed.
const dongbuddyNonceTTLSeconds = int64(180)

var (
	dongbuddyNonceMu   sync.Mutex
	dongbuddyNonceSeen = make(map[string]int64)
)

// consumeDongbuddyNonce atomically claims a nonce. Returns false if the nonce
// was already consumed and has not expired yet (replay). Expired entries are
// swept on every call. nowUnix is injected by the caller — never reads the
// wall clock.
func consumeDongbuddyNonce(nonce string, nowUnix int64) bool {
	dongbuddyNonceMu.Lock()
	defer dongbuddyNonceMu.Unlock()

	for seen, expiresAt := range dongbuddyNonceSeen {
		if expiresAt <= nowUnix {
			delete(dongbuddyNonceSeen, seen)
		}
	}
	if expiresAt, ok := dongbuddyNonceSeen[nonce]; ok && expiresAt > nowUnix {
		return false
	}
	dongbuddyNonceSeen[nonce] = nowUnix + dongbuddyNonceTTLSeconds
	return true
}

// dongbuddyDefaultTokenName is the fixed sk- key name the managed account
// carries; recover reads it back verbatim (INV-1) and only mints a fresh one
// when it is missing or dead.
const dongbuddyDefaultTokenName = "kunbuddy-default"

// dongbuddyUsernameRe is the managed-account shape gate, kept byte-for-byte
// identical to the kunbuddy-ultra client regex. The SQL LIKE 'kb-%' filter is
// case-insensitive and registration is open, so a stranger can squat a
// kb-prefixed username with a victim's phone in display_name; anything that
// is not exactly kb-<8 lowercase hex> is treated as not found (requirement A).
var dongbuddyUsernameRe = regexp.MustCompile(`^kb-[0-9a-f]{8}$`)

// maskPhone redacts a phone for audit logs, keeping the first 3 and last 4
// characters (INV-4). Anything too short to redact meaningfully is fully
// masked so a malformed value never leaks whole.
func maskPhone(phone string) string {
	if len(phone) <= 7 {
		return "***"
	}
	return phone[:3] + "****" + phone[len(phone)-4:]
}

// DongbuddyRecover handles POST /api/dongbuddy/recover: it verifies the HMAC
// ticket, then adopts the earliest kb- managed account whose display_name
// holds the phone, returning its username/group/access_token/sk- key. It is
// idempotent (INV-1): it never resets a password nor rotates a live
// access_token or sk- key; EnsureUserAccessToken (only when empty) and minting
// a fresh kunbuddy-default token (only when missing or dead) are the sole
// controlled side effects.
func DongbuddyRecover(c *gin.Context) {
	current := config.DongbuddyRecoverSecret
	previous := config.DongbuddyRecoverSecretPrevious
	if current == "" && previous == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"message": "dongbuddy recover not configured",
		})
		return
	}

	var body struct {
		Ticket string `json:"ticket"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "message": "invalid ticket"})
		return
	}

	payload, err := verifyDongbuddyTicket(body.Ticket, []string{current, previous}, time.Now().Unix())
	if err != nil {
		// Uniform 401 regardless of cause — do not distinguish bad/expired/
		// malformed to avoid an oracle for probing.
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "message": "invalid ticket"})
		return
	}
	// The nonce is burned here on successful verify (single-use). If a downstream
	// DB failure occurs after this point, a retry with the SAME ticket will 401
	// (nonce already consumed). That is acceptable semantics: the client holds the
	// recover secret and can self-heal by signing a fresh ticket, so we do not roll
	// the nonce back.
	if !consumeDongbuddyNonce(payload.Nonce, time.Now().Unix()) {
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "message": "invalid ticket"})
		return
	}

	notFound := func() {
		c.JSON(http.StatusOK, gin.H{"success": true, "message": "", "data": gin.H{"found": false}})
	}
	// Internal failures must NOT answer found:false — that would tell the
	// client "no such account" and invite re-registration. They go through the
	// standard one-api success:false envelope instead.
	internalError := func(what string, err error) {
		logger.SysError("[dongbuddy-recover] " + what + ": " + err.Error())
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "internal error"})
	}

	user, err := model.GetEarliestDongbuddyUserByPhone(payload.Phone)
	if err != nil {
		internalError("lookup failed", err)
		return
	}
	// Requirement A: shape gate — a squatted kb-prefixed username is not the
	// canonical managed account even though LIKE 'kb-%' matched it.
	if user == nil || !dongbuddyUsernameRe.MatchString(user.Username) {
		if user != nil {
			logger.SysLog(fmt.Sprintf("[dongbuddy-recover] reject username=%s phone=%s install=%s", user.Username, maskPhone(payload.Phone), payload.InstallId))
		}
		notFound()
		return
	}
	// Requirement B: a disabled account must not be adoptable.
	if user.Status != model.UserStatusEnabled {
		logger.SysLog(fmt.Sprintf("[dongbuddy-recover] reject disabled user=%s phone=%s install=%s", user.Username, maskPhone(payload.Phone), payload.InstallId))
		notFound()
		return
	}

	if err := model.EnsureUserAccessToken(user); err != nil {
		internalError("ensure access token failed", err)
		return
	}

	now := helper.GetTimestamp()
	token, err := model.GetUserTokenByName(user.Id, dongbuddyDefaultTokenName, now)
	if err != nil {
		internalError("token lookup failed", err)
		return
	}
	// Requirement C: a token that is not enabled or has expired counts as
	// missing. Minting a new row leaves any held credential untouched, so
	// INV-1 is preserved.
	dead := token == nil ||
		token.Status != model.TokenStatusEnabled ||
		(token.ExpiredTime != -1 && token.ExpiredTime < now)
	if dead {
		token = &model.Token{
			UserId: user.Id,
			Name:   dongbuddyDefaultTokenName,
			// BARE key, byte-for-byte mirroring controller/token.go AddToken. The
			// Token.Key column is char(48) and GenerateKey() already yields 48
			// chars, so a "sk-" prefix would overflow it; and middleware.TokenAuth
			// TrimPrefix("sk-")s the incoming key before lookup, so a stored
			// "sk-"-prefixed key would never authenticate (dead credential).
			Key:            random.GenerateKey(),
			Status:         model.TokenStatusEnabled,
			CreatedTime:    now,
			AccessedTime:   now,
			ExpiredTime:    -1,
			RemainQuota:    0,
			UnlimitedQuota: true,
		}
		if err := token.Insert(); err != nil {
			internalError("mint token failed", err)
			return
		}
	}

	logger.SysLog(fmt.Sprintf("[dongbuddy-recover] phone=%s user=%s install=%s", maskPhone(payload.Phone), user.Username, payload.InstallId))
	// Requirement F: build data by explicitly picking id/username/group — never
	// serialize the whole User (which would carry the password hash / INV-4).
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data": gin.H{
			"found": true,
			"user": gin.H{
				"id":       user.Id,
				"username": user.Username,
				"group":    user.Group,
			},
			"accessToken": user.AccessToken,
			"apiKey":      token.Key,
		},
	})
}
