package controller

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
)

// Shared cross-repo test vectors, locked byte-for-byte with the kunbuddy-ultra
// TypeScript client (wire contract: ticket = base64url(payloadJson) + "." +
// base64url(hmac-sha256(secret, payloadSegment)), RawURLEncoding / no padding).
// Do NOT edit these literals: any drift breaks the contract between the two repos.
const (
	testRecoverSecret  = "test-recover-secret"
	testPayloadSegment = "eyJwaG9uZSI6Iis4NjEzNzExMTEyMjIyIiwiaW5zdGFsbElkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1Iiwibm9uY2UiOiJmaXhlZC1ub25jZS0xIiwiaWF0IjoxNzYxODAwMDAwLCJleHAiOjE3NjE4MDAwOTB9"
	testSigSegment     = "0ZjlDRFPpvy-gMm4KAAfi2Pg0skZ-e0cLPM3fHH9RbA"
)

// signTestTicket builds a ticket from an arbitrary payload with the shared
// test secret. Used for lifetime-boundary cases the shared vector cannot
// express (its iat/exp are pinned by the cross-repo contract). Marshal order
// follows the struct field order, which is the locked wire field order.
func signTestTicket(t *testing.T, payload DongbuddyTicketPayload) string {
	t.Helper()
	payloadJson, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	payloadSegment := base64.RawURLEncoding.EncodeToString(payloadJson)
	mac := hmac.New(sha256.New, []byte(testRecoverSecret))
	mac.Write([]byte(payloadSegment))
	return payloadSegment + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestVerifyDongbuddyTicket_ValidSharedVector(t *testing.T) {
	ticket := testPayloadSegment + "." + testSigSegment
	payload, err := verifyDongbuddyTicket(ticket, []string{testRecoverSecret}, 1761800050)
	if err != nil {
		t.Fatalf("expected valid ticket, got error: %v", err)
	}
	if payload.Phone != "+8613711112222" {
		t.Errorf("Phone = %q, want %q", payload.Phone, "+8613711112222")
	}
	if payload.InstallId != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("InstallId = %q, want %q", payload.InstallId, "11111111-2222-3333-4444-555555555555")
	}
	if payload.Nonce != "fixed-nonce-1" {
		t.Errorf("Nonce = %q, want %q", payload.Nonce, "fixed-nonce-1")
	}
	if payload.Iat != 1761800000 {
		t.Errorf("Iat = %d, want 1761800000", payload.Iat)
	}
	if payload.Exp != 1761800090 {
		t.Errorf("Exp = %d, want 1761800090", payload.Exp)
	}
}

func TestVerifyDongbuddyTicket_Expired(t *testing.T) {
	ticket := testPayloadSegment + "." + testSigSegment
	// exp = 1761800090; exp <= nowUnix must be rejected.
	if _, err := verifyDongbuddyTicket(ticket, []string{testRecoverSecret}, 1761800091); err == nil {
		t.Fatal("expected error for expired ticket, got nil")
	}
}

// TestVerifyDongbuddyTicket_ExpExactBoundary pins the equality branch of
// payload.Exp <= nowUnix: the shared vector (exp = 1761800090) at
// nowUnix == exp exactly must already be rejected — the ticket is dead the
// instant its expiry second arrives, not one second later.
func TestVerifyDongbuddyTicket_ExpExactBoundary(t *testing.T) {
	ticket := testPayloadSegment + "." + testSigSegment
	if _, err := verifyDongbuddyTicket(ticket, []string{testRecoverSecret}, 1761800090); err == nil {
		t.Fatal("expected error when nowUnix == exp exactly, got nil")
	}
}

// TestVerifyDongbuddyTicket_LifetimeCap pins the defense-in-depth lifetime
// check (exp - iat <= 90): a secret holder must not be able to sign an
// over-long ticket that outlives the nonce replay-sweep window.
func TestVerifyDongbuddyTicket_LifetimeCap(t *testing.T) {
	base := DongbuddyTicketPayload{
		Phone:     "+8613711112222",
		InstallId: "11111111-2222-3333-4444-555555555555",
		Nonce:     "lifetime-nonce",
		Iat:       1761800000,
	}

	// exp = iat + 91 exceeds the contracted 90s lifetime: must be rejected
	// even though it is not yet expired at nowUnix.
	over := base
	over.Exp = base.Iat + 91
	if _, err := verifyDongbuddyTicket(signTestTicket(t, over), []string{testRecoverSecret}, 1761800050); err == nil {
		t.Fatal("expected error for lifetime 91s > 90s cap, got nil")
	}

	// exp = iat + 90 is exactly the contracted lifetime: must verify.
	exact := base
	exact.Exp = base.Iat + 90
	if _, err := verifyDongbuddyTicket(signTestTicket(t, exact), []string{testRecoverSecret}, 1761800050); err != nil {
		t.Fatalf("expected lifetime == 90s to verify, got error: %v", err)
	}
}

// TestVerifyDongbuddyTicket_IatUpperBound pins the future-ticket guard
// (final-review Important #1): without an iat upper bound a secret holder
// could sign iat = now+24h, exp = iat+90 and submit it TODAY — it verifies
// now, and once the 180s nonce sweep drops the entry the same ticket stays
// replayable (and transferable to a non-secret-holder) for ~24h. That is the
// exact shape dongbuddyMaxTicketLifetimeSeconds was added to prevent, sneaking
// back in through the iat axis. 30s of skew is tolerated for fast client
// clocks; anything beyond is rejected.
func TestVerifyDongbuddyTicket_IatUpperBound(t *testing.T) {
	const now = int64(1761800050)
	base := DongbuddyTicketPayload{
		Phone:     "+8613711112222",
		InstallId: "11111111-2222-3333-4444-555555555555",
	}

	// iat = now + 31 exceeds the 30s skew allowance: must be rejected even
	// though the ticket is not yet expired at nowUnix.
	over := base
	over.Nonce = "iat-upper-nonce-over"
	over.Iat = now + 31
	over.Exp = over.Iat + 90
	if _, err := verifyDongbuddyTicket(signTestTicket(t, over), []string{testRecoverSecret}, now); err == nil {
		t.Fatal("expected error for iat 31s in the future, got nil")
	}

	// iat = now + 30 is exactly the skew allowance: must verify.
	exact := base
	exact.Nonce = "iat-upper-nonce-exact"
	exact.Iat = now + 30
	exact.Exp = exact.Iat + 90
	if _, err := verifyDongbuddyTicket(signTestTicket(t, exact), []string{testRecoverSecret}, now); err != nil {
		t.Fatalf("expected iat == now+30 (skew bound) to verify, got error: %v", err)
	}

	// The shared cross-repo vector (iat=1761800000 < nowUnix=1761800050) must
	// stay unaffected — pinned by TestVerifyDongbuddyTicket_ValidSharedVector.
}

func TestVerifyDongbuddyTicket_BadSig(t *testing.T) {
	// Corrupt the signature by flipping the first character ('0' -> '1'),
	// which is fully within the used bits so the decoded bytes differ. Still
	// valid base64url, so this must fail on hmac.Equal, not on decoding.
	badSig := "1" + testSigSegment[1:]
	ticket := testPayloadSegment + "." + badSig
	if _, err := verifyDongbuddyTicket(ticket, []string{testRecoverSecret}, 1761800050); err == nil {
		t.Fatal("expected error for bad signature, got nil")
	}
}

func TestVerifyDongbuddyTicket_Malformed(t *testing.T) {
	cases := map[string]string{
		"no dot":  "abc",
		"empty":   "",
		"one dot": testPayloadSegment + ".",
	}
	for name, ticket := range cases {
		if _, err := verifyDongbuddyTicket(ticket, []string{testRecoverSecret}, 1761800050); err == nil {
			t.Errorf("case %q: expected error for malformed ticket %q, got nil", name, ticket)
		}
	}
}

func TestVerifyDongbuddyTicket_PreviousSecret(t *testing.T) {
	ticket := testPayloadSegment + "." + testSigSegment
	// Signed with the old secret during key rotation: must still verify.
	payload, err := verifyDongbuddyTicket(ticket, []string{"new-secret", testRecoverSecret}, 1761800050)
	if err != nil {
		t.Fatalf("expected ticket to verify with previous secret, got error: %v", err)
	}
	if payload.Phone != "+8613711112222" {
		t.Errorf("Phone = %q, want %q", payload.Phone, "+8613711112222")
	}
	// Empty secrets in the list are skipped, not treated as a key.
	if _, err := verifyDongbuddyTicket(ticket, []string{""}, 1761800050); err == nil {
		t.Fatal("expected error when only an empty secret is configured, got nil")
	}
}

func TestConsumeDongbuddyNonce_SingleUse(t *testing.T) {
	const now = int64(1761800050)
	if !consumeDongbuddyNonce("nonce-single-use-a", now) {
		t.Fatal("first consumption of a fresh nonce should succeed")
	}
	if consumeDongbuddyNonce("nonce-single-use-a", now) {
		t.Fatal("second consumption of the same nonce should be rejected (replay)")
	}
	if !consumeDongbuddyNonce("nonce-single-use-b", now) {
		t.Fatal("a different nonce should still be consumable")
	}
}

// TestConsumeDongbuddyNonce_TTLExpiry pins the sweep semantics (final-review
// 4f, pins existing behavior): once the 180s TTL has passed, the same nonce
// is consumable again — the entry is gone from the store, which is exactly
// why the iat upper bound (Important #1) must keep tickets from outliving it.
func TestConsumeDongbuddyNonce_TTLExpiry(t *testing.T) {
	const now = int64(1761800050)
	if !consumeDongbuddyNonce("nonce-ttl-expiry", now) {
		t.Fatal("first consumption should succeed")
	}
	if consumeDongbuddyNonce("nonce-ttl-expiry", now+dongbuddyNonceTTLSeconds-1) {
		t.Fatal("inside the TTL the entry must still block replay")
	}
	if !consumeDongbuddyNonce("nonce-ttl-expiry", now+dongbuddyNonceTTLSeconds+1) {
		t.Fatal("after the TTL the swept nonce must be consumable again")
	}
}

// TestConsumeDongbuddyPhoneQuota exercises the per-phone sliding-window gate
// directly (final-review Important #2): limit 5 per 1200s window, per-phone
// isolation, expired hits swept out of the window.
func TestConsumeDongbuddyPhoneQuota(t *testing.T) {
	const now = int64(1761800050)
	const phone = "+8613755559001"
	const other = "+8613755559002"

	for i := 0; i < dongbuddyPhoneRateLimit; i++ {
		if !consumeDongbuddyPhoneQuota(phone, now+int64(i)) {
			t.Fatalf("call %d within the limit must be allowed", i+1)
		}
	}
	if consumeDongbuddyPhoneQuota(phone, now+10) {
		t.Fatal("6th call inside the window must be rejected")
	}
	if !consumeDongbuddyPhoneQuota(other, now+10) {
		t.Fatal("a different phone must keep its own quota")
	}
	// Once the window has rolled fully past the recorded hits, quota returns.
	if !consumeDongbuddyPhoneQuota(phone, now+dongbuddyPhoneRateWindowSeconds+1) {
		t.Fatal("after the window rolls over the phone must recover its quota")
	}
}

// TestMaskPhone pins the audit-log redaction shapes (final-review 4c):
// E.164 keeps first 3 + last 4, anything too short to redact meaningfully
// (<= 7 chars) is fully masked so a malformed value never leaks whole.
func TestMaskPhone(t *testing.T) {
	cases := []struct {
		name  string
		phone string
		want  string
	}{
		{"14-char E.164", "+8613711112222", "+86****2222"},
		{"exactly 8 chars", "12345678", "123****5678"},
		{"7 chars fully masked", "1234567", "***"},
		{"short junk fully masked", "abc", "***"},
		{"empty fully masked", "", "***"},
	}
	for _, tc := range cases {
		if got := maskPhone(tc.phone); got != tc.want {
			t.Errorf("%s: maskPhone(%q) = %q, want %q", tc.name, tc.phone, got, tc.want)
		}
	}
}

// TestRedactDuplicateEntryValue pins the credential-echo scrub (final-review
// 4a): MySQL duplicate-key errors embed the colliding VALUE, which on the
// access_token unique index is somebody's live credential — it must never
// reach the log verbatim.
func TestRedactDuplicateEntryValue(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			"duplicate entry redacted",
			"Error 1062 (23000): Duplicate entry 'abc-secret-token' for key 'users.access_token'",
			"Error 1062 (23000): Duplicate entry '<redacted>' for key 'users.access_token'",
		},
		{
			"multiple occurrences all redacted",
			"Duplicate entry 'one' then Duplicate entry 'two'",
			"Duplicate entry '<redacted>' then Duplicate entry '<redacted>'",
		},
		{
			"no duplicate entry passes through",
			"dial tcp 127.0.0.1:3306: connect: connection refused",
			"dial tcp 127.0.0.1:3306: connect: connection refused",
		},
		{
			"empty string",
			"",
			"",
		},
	}
	for _, tc := range cases {
		if got := redactDuplicateEntryValue(tc.in); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
