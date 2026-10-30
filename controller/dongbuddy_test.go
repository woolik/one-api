package controller

import "testing"

// Shared cross-repo test vectors, locked byte-for-byte with the kunbuddy-ultra
// TypeScript client (wire contract: ticket = base64url(payloadJson) + "." +
// base64url(hmac-sha256(secret, payloadSegment)), RawURLEncoding / no padding).
// Do NOT edit these literals: any drift breaks the contract between the two repos.
const (
	testRecoverSecret  = "test-recover-secret"
	testPayloadSegment = "eyJwaG9uZSI6Iis4NjEzNzExMTEyMjIyIiwiaW5zdGFsbElkIjoiMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1Iiwibm9uY2UiOiJmaXhlZC1ub25jZS0xIiwiaWF0IjoxNzYxODAwMDAwLCJleHAiOjE3NjE4MDAwOTB9"
	testSigSegment     = "0ZjlDRFPpvy-gMm4KAAfi2Pg0skZ-e0cLPM3fHH9RbA"
)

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
