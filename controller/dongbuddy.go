package controller

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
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
