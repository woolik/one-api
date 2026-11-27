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
	"github.com/songquanpeng/one-api/common"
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

// dongbuddyMaxClockSkewSeconds bounds how far a ticket's iat may sit in the
// FUTURE relative to server time. Without it a secret holder could sign
// iat = now+24h / exp = iat+90 and redeem it today: it verifies immediately,
// and after the 180s nonce sweep the same ticket stays replayable (and
// transferable to a non-holder) for ~24h — the future-ticket replay window
// the lifetime cap above was meant to close, re-opened through the iat axis.
// 30s is tolerated purely for client clocks running slightly fast.
const dongbuddyMaxClockSkewSeconds = int64(30)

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
	// Future-ticket guard (see dongbuddyMaxClockSkewSeconds): iat may run at
	// most 30s ahead of server time, so a ticket cannot be pre-signed to stay
	// replayable long after its nonce entry is swept.
	if payload.Iat > nowUnix+dongbuddyMaxClockSkewSeconds {
		return nil, errors.New("dongbuddy ticket: iat too far in the future")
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

// Phone-dimension rate limit (spec §6 requires BOTH per-IP and per-phone).
// The route already carries middleware.CriticalRateLimit() (20/20min per IP,
// shared with login/register); this in-process gate adds the per-phone
// dimension using the same sync.Mutex + map pattern as the nonce store —
// single-process deployment, no shared store needed. The quota check runs
// AFTER verify+nonce succeed, so unauthenticated requests neither consume
// quota nor pollute the counters.
const (
	dongbuddyPhoneRateLimit         = 5
	dongbuddyPhoneRateWindowSeconds = int64(1200)
)

// dongbuddyNowUnix is the handler's clock seam: production reads the wall
// clock, tests replace it to exercise window rollover deterministically. This
// extends the existing injection style of verifyDongbuddyTicket/consume-
// DongbuddyNonce (nowUnix parameters) to the handler body itself.
var dongbuddyNowUnix = func() int64 { return time.Now().Unix() }

var (
	dongbuddyPhoneMu   sync.Mutex
	dongbuddyPhoneHits = make(map[string][]int64)
)

// consumeDongbuddyPhoneQuota claims one slot of the phone's rolling window
// (dongbuddyPhoneRateLimit per dongbuddyPhoneRateWindowSeconds). Returns false
// when the window is full. Hits older than the window are swept on every call,
// for this phone and others alike, so the map cannot grow without bound.
// nowUnix is injected by the caller — never reads the wall clock.
func consumeDongbuddyPhoneQuota(phone string, nowUnix int64) bool {
	dongbuddyPhoneMu.Lock()
	defer dongbuddyPhoneMu.Unlock()

	windowStart := nowUnix - dongbuddyPhoneRateWindowSeconds
	for seen, hits := range dongbuddyPhoneHits {
		kept := hits[:0]
		for _, ts := range hits {
			if ts > windowStart {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(dongbuddyPhoneHits, seen)
		} else {
			dongbuddyPhoneHits[seen] = kept
		}
	}
	if len(dongbuddyPhoneHits[phone]) >= dongbuddyPhoneRateLimit {
		return false
	}
	dongbuddyPhoneHits[phone] = append(dongbuddyPhoneHits[phone], nowUnix)
	return true
}

// duplicateEntryValueRe matches the value echo in MySQL error 1062
// ("Duplicate entry '<value>' for key '<index>'"). On this fork's unique
// indexes (access_token, aff_code) the echoed value can be somebody's live
// credential, so it must never reach the log verbatim.
var duplicateEntryValueRe = regexp.MustCompile(`Duplicate entry '[^']*'`)

// redactDuplicateEntryValue blanks the colliding value out of a duplicate-key
// error message while keeping the index name for diagnosis.
func redactDuplicateEntryValue(msg string) string {
	return duplicateEntryValueRe.ReplaceAllString(msg, "Duplicate entry '<redacted>'")
}

// dongbuddyRedisWarnOnce guards a one-shot deployment warning: the nonce and
// phone-rate stores are in-memory and therefore assume a single replica; a
// Redis-enabled (multi-replica) deployment would let requests round-robin
// past both guards. Plain sync.Once, not sync.OnceFunc — go.mod is go 1.20.
var dongbuddyRedisWarnOnce sync.Once

func warnIfDongbuddyStoresAssumeSingleReplica() {
	dongbuddyRedisWarnOnce.Do(func() {
		if common.RedisEnabled {
			logger.SysLog("[dongbuddy-recover] WARNING: in-memory nonce/phone-rate stores assume single replica")
		}
	})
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

// dongbuddyCandidateLimit bounds the candidate traversal so an adversarial
// pile of squat rows can neither flood memory nor push the canonical account
// out of the scanned window; a legitimate phone holds one managed account.
const dongbuddyCandidateLimit = 10
const dongbuddyRetryAfterSeconds = 1200

// maskPhone redacts a phone for audit logs, keeping the first 3 and last 4
// characters (INV-4). Anything too short to redact meaningfully is fully
// masked so a malformed value never leaks whole.
func maskPhone(phone string) string {
	if len(phone) <= 7 {
		return "***"
	}
	return phone[:3] + "****" + phone[len(phone)-4:]
}

// dongbuddyDeriveUsername maps an installId to its managed-account username
// using the CROSS-REPO CONTRACT, byte-for-byte identical to the kunbuddy-ultra
// client's installId.ts toUsername (`kb-${installId.replace(/-/g,"").slice(0,8)}`
// — a UUID is naturally lowercase, so the client needs no ToLower; the server
// adds ToLower to stay correct for any casing). Derivation: strip dashes →
// lowercase → first 8 chars → "kb-" prefix. A stripped value shorter than 8
// chars cannot form a username (the [:8] slice would panic) → not ok. The caller
// still runs the shape gate ^kb-[0-9a-f]{8}$ on the result, so a derivation from
// non-hex chars (e.g. "zzzz…") is rejected there.
func dongbuddyDeriveUsername(installId string) (string, bool) {
	stripped := strings.ToLower(strings.ReplaceAll(installId, "-", ""))
	if len(stripped) < 8 {
		return "", false
	}
	return "kb-" + stripped[:8], true
}

func dongbuddyRateLimited(c *gin.Context, route string, phone string, installId string) {
	c.Header("Retry-After", fmt.Sprintf("%d", dongbuddyRetryAfterSeconds))
	c.JSON(http.StatusTooManyRequests, gin.H{
		"success":     false,
		"message":     "dongbuddy sync rate limited",
		"retry_after": dongbuddyRetryAfterSeconds,
	})
	logger.SysLog(fmt.Sprintf("[dongbuddy-%s] rate limit phone=%s install=%s", route, maskPhone(phone), installId))
}

// DongbuddyLinkPhone handles POST /api/dongbuddy/link-phone: the SMS-asserted
// phone-ownership link that is the SOLE writer of the User.Phone 专列. It reuses
// recover's entire front chain — secret dual-key gate (503) → body.ticket →
// verifyDongbuddyTicket (incl. iat upper bound) → consumeDongbuddyNonce (single
// use) → per-phone rate-limit gate (over-limit is the SAME uniform 401 as a
// ticket failure, no new oracle) — then derives the username from installId,
// gates it, checks the account and the phone-conflict, and links. Business
// rejections answer HTTP 200 with {linked:false, reason} (no_account /
// already_linked); only a real DB failure uses the success:false envelope.
func DongbuddyLinkPhone(c *gin.Context) {
	warnIfDongbuddyStoresAssumeSingleReplica()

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

	payload, err := verifyDongbuddyTicket(body.Ticket, []string{current, previous}, dongbuddyNowUnix())
	if err != nil {
		// Uniform 401 regardless of cause — no oracle for probing.
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "message": "invalid ticket"})
		return
	}
	if !consumeDongbuddyNonce(payload.Nonce, dongbuddyNowUnix()) {
		logger.SysLog(fmt.Sprintf("[dongbuddy-link] reject replay phone=%s install=%s", maskPhone(payload.Phone), payload.InstallId))
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "message": "invalid ticket"})
		return
	}
	// Per-phone quota gate, reused verbatim from recover (spec §6 second
	// dimension). The client must be able to distinguish retryable backpressure
	// from "no account", so this is an explicit 429 with Retry-After.
	if !consumeDongbuddyPhoneQuota(payload.Phone, dongbuddyNowUnix()) {
		dongbuddyRateLimited(c, "link", payload.Phone, payload.InstallId)
		return
	}

	// Past here the request is authenticated; business outcomes are 200 + reason.
	deny := func(reason string) {
		c.JSON(http.StatusOK, gin.H{"success": true, "message": "", "data": gin.H{"linked": false, "reason": reason}})
	}
	internalError := func(what string, err error) {
		logger.SysError("[dongbuddy-link] " + what + ": " + redactDuplicateEntryValue(err.Error()))
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "internal error"})
	}

	// Defensive: an empty phone would match the default-'' Phone column of every
	// unlinked account in both the conflict gate and recover candidates. A
	// legitimate SMS-asserted phone is never empty; reject it as no_account
	// (no new oracle) rather than risk a mass-match link.
	if payload.Phone == "" {
		logger.SysLog(fmt.Sprintf("[dongbuddy-link] no_account empty-phone install=%s", payload.InstallId))
		deny("no_account")
		return
	}

	// installId → username (cross-repo contract), then the shape gate.
	username, ok := dongbuddyDeriveUsername(payload.InstallId)
	if !ok || !dongbuddyUsernameRe.MatchString(username) {
		logger.SysLog(fmt.Sprintf("[dongbuddy-link] no_account bad-username install=%s phone=%s", payload.InstallId, maskPhone(payload.Phone)))
		deny("no_account")
		return
	}

	existing, err := model.GetDongbuddyUserByUsername(username)
	if err != nil {
		internalError("lookup user failed", err)
		return
	}
	if existing != nil && existing.Status != model.UserStatusEnabled {
		logger.SysLog(fmt.Sprintf("[dongbuddy-link] no_account disabled username=%s phone=%s install=%s", username, maskPhone(payload.Phone), payload.InstallId))
		deny("no_account")
		return
	}

	user, _, err := model.SyncDongbuddyAccount(payload.Phone, username, config.DongbuddyNewUserGroup)
	if err != nil {
		internalError("sync failed", err)
		return
	}
	if user.Username != username {
		logger.SysLog(fmt.Sprintf("[dongbuddy-link] already_linked username=%s phone=%s install=%s", username, maskPhone(payload.Phone), payload.InstallId))
		deny("already_linked")
		return
	}
	logger.SysLog(fmt.Sprintf("[dongbuddy-link] linked username=%s phone=%s install=%s", username, maskPhone(payload.Phone), payload.InstallId))
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "", "data": gin.H{"linked": true}})
}

// DongbuddySyncAccount handles POST /api/dongbuddy/sync-account. It is the
// authoritative phone -> account path: an existing link is returned, an absent
// link is created, and both paths happen under the phone-link unique key. The
// endpoint never asks the client to register first, closing the old
// recover-then-register race that forked accounts when recover was rate-limited.
func DongbuddySyncAccount(c *gin.Context) {
	warnIfDongbuddyStoresAssumeSingleReplica()

	current := config.DongbuddyRecoverSecret
	previous := config.DongbuddyRecoverSecretPrevious
	if current == "" && previous == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"message": "dongbuddy sync not configured",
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

	payload, err := verifyDongbuddyTicket(body.Ticket, []string{current, previous}, dongbuddyNowUnix())
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "message": "invalid ticket"})
		return
	}
	if !consumeDongbuddyNonce(payload.Nonce, dongbuddyNowUnix()) {
		logger.SysLog(fmt.Sprintf("[dongbuddy-sync] reject replay phone=%s install=%s", maskPhone(payload.Phone), payload.InstallId))
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "message": "invalid ticket"})
		return
	}
	if !consumeDongbuddyPhoneQuota(payload.Phone, dongbuddyNowUnix()) {
		dongbuddyRateLimited(c, "sync", payload.Phone, payload.InstallId)
		return
	}

	if payload.Phone == "" {
		logger.SysLog(fmt.Sprintf("[dongbuddy-sync] invalid empty-phone install=%s", payload.InstallId))
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "invalid phone"})
		return
	}
	username, ok := dongbuddyDeriveUsername(payload.InstallId)
	if !ok || !dongbuddyUsernameRe.MatchString(username) {
		logger.SysLog(fmt.Sprintf("[dongbuddy-sync] invalid username install=%s phone=%s", payload.InstallId, maskPhone(payload.Phone)))
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "invalid install id"})
		return
	}

	user, token, err := model.SyncDongbuddyAccount(payload.Phone, username, config.DongbuddyNewUserGroup)
	if err != nil {
		logger.SysError("[dongbuddy-sync] sync failed: " + redactDuplicateEntryValue(err.Error()))
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "internal error"})
		return
	}
	if user.AccessToken == "" || token.Key == "" {
		logger.SysError("[dongbuddy-sync] malformed credentials")
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "internal error"})
		return
	}

	logger.SysLog(fmt.Sprintf("[dongbuddy-sync] phone=%s user=%s install=%s", maskPhone(payload.Phone), user.Username, payload.InstallId))
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "",
		"data": gin.H{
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

// DongbuddyRecover handles POST /api/dongbuddy/recover: it verifies the HMAC
// ticket, then adopts the earliest kb- managed account whose Phone 专列 holds
// the phone (link-phone is the sole writer of that column, so adoption can no
// longer be squatted via an open display_name edit), returning its
// username/group/access_token/sk- key. It is
// idempotent (INV-1): it never resets a password nor rotates a live
// access_token or sk- key; EnsureUserAccessToken (only when empty) and minting
// a fresh kunbuddy-default token (only when missing or dead) are the sole
// controlled side effects.
func DongbuddyRecover(c *gin.Context) {
	warnIfDongbuddyStoresAssumeSingleReplica()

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

	payload, err := verifyDongbuddyTicket(body.Ticket, []string{current, previous}, dongbuddyNowUnix())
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
	if !consumeDongbuddyNonce(payload.Nonce, dongbuddyNowUnix()) {
		logger.SysLog(fmt.Sprintf("[dongbuddy-recover] reject replay phone=%s install=%s", maskPhone(payload.Phone), payload.InstallId))
		c.JSON(http.StatusUnauthorized, gin.H{"success": false, "message": "invalid ticket"})
		return
	}
	// Per-phone quota gate (spec §6 second dimension). Checkpoint sits AFTER
	// verify+nonce succeed so unauthenticated requests consume no quota. 429
	// carries Retry-After because treating it as not-found causes account forks.
	if !consumeDongbuddyPhoneQuota(payload.Phone, dongbuddyNowUnix()) {
		dongbuddyRateLimited(c, "recover", payload.Phone, payload.InstallId)
		return
	}

	notFound := func() {
		c.JSON(http.StatusOK, gin.H{"success": true, "message": "", "data": gin.H{"found": false}})
	}
	// Internal failures must NOT answer found:false — that would tell the
	// client "no such account" and invite re-registration. They go through the
	// standard one-api success:false envelope instead. The error text passes
	// through redactDuplicateEntryValue because MySQL 1062 echoes the
	// colliding VALUE, which on the access_token unique index is a live
	// credential that must never reach the log verbatim.
	internalError := func(what string, err error) {
		logger.SysError("[dongbuddy-recover] " + what + ": " + redactDuplicateEntryValue(err.Error()))
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "internal error"})
	}

	candidates, err := model.GetDongbuddyUserCandidatesByPhone(payload.Phone, dongbuddyCandidateLimit)
	if err != nil {
		internalError("lookup failed", err)
		return
	}
	if len(candidates) == 0 {
		logger.SysLog(fmt.Sprintf("[dongbuddy-recover] no candidate phone=%s install=%s", maskPhone(payload.Phone), payload.InstallId))
		notFound()
		return
	}
	// Candidate traversal (final-review Important #3): a single-row lookup let
	// an illegal-shape squat row with a smaller Id permanently shadow the
	// canonical account (registration-squatting DoS). Shape-illegal rows are
	// SKIPPED with an audit line; a shape-legal but disabled row STOPS the
	// traversal immediately — an admin ban must never be bypassed by falling
	// through to a later candidate. First row passing both gates is canonical.
	var user *model.User
	for _, candidate := range candidates {
		// Requirement A: shape gate — a squatted kb-prefixed username is not
		// the canonical managed account even though LIKE 'kb-%' matched it.
		if !dongbuddyUsernameRe.MatchString(candidate.Username) {
			logger.SysLog(fmt.Sprintf("[dongbuddy-recover] reject username=%s phone=%s install=%s", candidate.Username, maskPhone(payload.Phone), payload.InstallId))
			continue
		}
		// Requirement B: a disabled account must not be adoptable, and the
		// ban intent must not be circumvented by later candidates.
		if candidate.Status != model.UserStatusEnabled {
			logger.SysLog(fmt.Sprintf("[dongbuddy-recover] reject disabled user=%s phone=%s install=%s", candidate.Username, maskPhone(payload.Phone), payload.InstallId))
			notFound()
			return
		}
		user = candidate
		break
	}
	if user == nil {
		// Every candidate failed the shape gate (each already audit-logged).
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
