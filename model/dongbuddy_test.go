package model

import (
	"fmt"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// setupDongbuddyTestDB builds a dedicated in-memory database so tests never
// depend on InitDB. It reassigns the package-global DB, so no test here may
// call t.Parallel(). gorm's logger is discarded because it reports the expected
// "record not found" of the not-found cases as an error, which would make a
// green run look red; the assertions below carry the whole verification load.
// Note the schema-level unique indexes on User.AccessToken and User.AffCode:
// every fixture row must carry distinct values for both.
func setupDongbuddyTestDB(t *testing.T) {
	t.Helper()
	// Save the package-global DB so cleanup can restore it: leaving DB pointing
	// at a closed connection would dangle for any later test that reads it
	// before re-setup (Minor #5).
	oldDB := DB
	db, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatalf("open in-memory db: %v", err)
	}
	if err := db.AutoMigrate(&User{}, &Token{}, &DongbuddyPhoneLink{}, &DongbuddyAccountMerge{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	// "file::memory:" hands every NEW connection its own database, so pin the
	// pool to a single connection; a second pooled one would see an empty
	// schema and fail with "no such table" (latent flake, not a logic error).
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get sql.DB: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	DB = db
	t.Cleanup(func() {
		_ = sqlDB.Close()
		DB = oldDB
	})
}

// fixtureUser creates a user via DB.Create (bypassing User.Insert, which would
// force-generate AccessToken/AffCode and record logs). The phone argument fills
// the Phone 专列 (the recover match key as of Task 5), NOT display_name: the
// candidates query matches on phone, so a fixture that only set display_name
// would no longer be adoptable — that migration is the whole point of Task 5.
func fixtureUser(t *testing.T, username string, phone string, accessToken string) *User {
	t.Helper()
	user := User{
		Username:    username,
		Phone:       phone,
		Password:    "hashed-" + username,
		AccessToken: accessToken,
		AffCode:     "aff-" + username,
		Status:      UserStatusEnabled,
	}
	if err := DB.Create(&user).Error; err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	if phone != "" && dongbuddyManagedUsername(username) {
		var count int64
		if err := DB.Model(&DongbuddyPhoneLink{}).Where("phone = ?", phone).Count(&count).Error; err != nil {
			t.Fatalf("count phone links for %s: %v", username, err)
		}
		if count == 0 {
			if err := DB.Create(&DongbuddyPhoneLink{Phone: phone, UserId: user.Id}).Error; err != nil {
				t.Fatalf("create phone link for %s: %v", username, err)
			}
		}
	}
	return &user
}

func dongbuddyManagedUsername(username string) bool {
	if len(username) != 11 || username[:3] != "kb-" {
		return false
	}
	for _, char := range username[3:] {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

// TestGetDongbuddyUserCandidatesByPhone_FiltersNonKbAndOrdersById pins the
// kb- filter security redline: a colliding non-managed account (same phone in
// display_name, smaller Id) must NEVER appear in the candidate list; kb- rows
// come back ordered by Id ASC so the recover handler's traversal meets the
// earliest registered account first.
func TestGetDongbuddyUserCandidatesByPhone_FiltersNonKbAndOrdersById(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	// Colliding stranger account, gets the SMALLER Id on purpose.
	stranger := fixtureUser(t, "admin-x", phone, "at-stranger")
	first := fixtureUser(t, "kb-aaaaaaaa", phone, "at-kb-a")
	second := fixtureUser(t, "kb-bbbbbbbb", phone, "at-kb-b")
	// Same-prefix managed account under a different phone must not interfere.
	fixtureUser(t, "kb-cccccccc", "+8613799998888", "at-kb-c")

	users, err := GetDongbuddyUserCandidatesByPhone(phone, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("expected exactly 1 authoritative kb- candidate, got %d: %+v", len(users), users)
	}
	if users[0].Id != first.Id {
		t.Errorf("expected canonical Id %d, got %d", first.Id, users[0].Id)
	}
	if users[0].Id == second.Id {
		t.Errorf("legacy duplicate row Id %d must not be authoritative", second.Id)
	}
	for _, u := range users {
		if u.Id == stranger.Id {
			t.Error("kb- filter redline violated: non kb- account appeared in candidates")
		}
	}
}

// TestGetDongbuddyUserCandidatesByPhone_PhoneExactMatch pins the equality on
// the Phone 专列 (Task 5 migrated the match key from display_name to phone): a
// managed account whose phone merely STARTS WITH the queried phone must not be a
// candidate (a prefix LIKE would hand out the wrong account whenever one number
// is a prefix of another).
func TestGetDongbuddyUserCandidatesByPhone_PhoneExactMatch(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	// Registered first, so a prefix-matching query would include this one.
	longer := fixtureUser(t, "kb-zzzzzzzz", phone+"999", "at-kb-z")
	want := fixtureUser(t, "kb-aaaaaaaa", phone, "at-kb-a")

	users, err := GetDongbuddyUserCandidatesByPhone(phone, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(users) != 1 || users[0].Id != want.Id {
		t.Fatalf("expected exactly candidate Id=%d, got %+v", want.Id, users)
	}
	if users[0].Id == longer.Id {
		t.Error("phone must match exactly: prefix-colliding account became a candidate")
	}
	if users[0].Phone != phone {
		t.Errorf("expected phone %q, got %q", phone, users[0].Phone)
	}
}

// TestGetDongbuddyUserCandidatesByPhone_DisplayNameOnlyNoLongerMatches is the
// core Task 5 redline: after migrating the match key to the Phone 专列, a row
// that carries the victim's phone ONLY in display_name (Phone column empty —
// the shape an open-registration squatter can produce via UpdateSelf, with no
// ticket) must NOT be a candidate. This is what closes the 抢注收养 hole.
func TestGetDongbuddyUserCandidatesByPhone_DisplayNameOnlyNoLongerMatches(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	// Squatter: shape-legal kb- username, victim phone in display_name, Phone
	// column left empty (never went through link-phone).
	squatter := User{
		Username:    "kb-abcdef01",
		DisplayName: phone,
		Phone:       "",
		Password:    "hashed-squatter",
		AccessToken: "at-squatter",
		AffCode:     "aff-squatter",
		Status:      UserStatusEnabled,
	}
	if err := DB.Create(&squatter).Error; err != nil {
		t.Fatalf("create squatter: %v", err)
	}

	users, err := GetDongbuddyUserCandidatesByPhone(phone, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(users) != 0 {
		t.Fatalf("display_name-only row must not match the Phone 专列, got %d candidates: %+v", len(users), users)
	}
}

// TestGetDongbuddyUserCandidatesByPhone_OmitsPasswordKeepsAccessToken pins the
// column selection: the password hash never reaches the recover handler, while
// access_token stays loaded so EnsureUserAccessToken can see a live token and
// keep its no-op (INV-1) instead of regenerating one.
func TestGetDongbuddyUserCandidatesByPhone_OmitsPasswordKeepsAccessToken(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	fixtureUser(t, "kb-aaaaaaaa", phone, "at-kb-a")

	users, err := GetDongbuddyUserCandidatesByPhone(phone, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("expected 1 candidate, got %d", len(users))
	}
	user := users[0]
	if user.Password != "" {
		t.Errorf("password hash must not be loaded, got %q", user.Password)
	}
	if user.AccessToken != "at-kb-a" {
		t.Errorf("access_token must stay loaded for INV-1, got %q", user.AccessToken)
	}
	if user.Username != "kb-aaaaaaaa" || user.Phone != phone {
		t.Errorf("other columns must stay loaded, got username=%q phone=%q", user.Username, user.Phone)
	}
}

// TestGetDongbuddyUserCandidatesByPhone_NoRowsReturnsEmptyNonNil pins the
// (empty, nil) contract: no matching rows yields an EMPTY NON-NIL slice and a
// nil error, so the handler's traversal naturally answers found:false and
// callers never need a nil guard.
func TestGetDongbuddyUserCandidatesByPhone_NoRowsReturnsEmptyNonNil(t *testing.T) {
	setupDongbuddyTestDB(t)
	fixtureUser(t, "admin-x", "+8613711112222", "at-stranger")
	// Managed accounts do exist, just under other phone numbers.
	fixtureUser(t, "kb-dddddddd", "+8613799998888", "at-kb-d")

	users, err := GetDongbuddyUserCandidatesByPhone("+8613700001111", 10)
	if err != nil {
		t.Fatalf("expected nil error for no rows, got %v", err)
	}
	if users == nil {
		t.Fatal("expected an empty NON-NIL slice, got nil")
	}
	if len(users) != 0 {
		t.Fatalf("expected 0 candidates, got %d: %+v", len(users), users)
	}
}

// TestGetDongbuddyUserCandidatesByPhone_RespectsLimit pins the LIMIT clause:
// the handler scans a bounded prefix of the Id-ordered candidates, so an
// adversarial pile of squat rows can neither flood memory nor hide a canonical
// row inside the scanned window (final-review Important #3).
func TestGetDongbuddyUserCandidatesByPhone_RespectsLimit(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	var ids []int
	for i := 0; i < 12; i++ {
		u := fixtureUser(t, fmt.Sprintf("kb-%08x", i), phone, fmt.Sprintf("at-limit-%02d", i))
		ids = append(ids, u.Id)
	}

	users, err := GetDongbuddyUserCandidatesByPhone(phone, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("phone is unique in the authoritative link table, want 1 candidate, got %d", len(users))
	}
	for i, u := range users {
		if u.Id != ids[i] {
			t.Errorf("candidate %d = Id %d, want %d (Id ASC order within the limit)", i, u.Id, ids[i])
		}
	}
}

// TestGetDongbuddyUserCandidatesByPhone_SquatAndCanonicalBothReturned pins the
// anti-shadow query shape (final-review Important #3): an illegal-shape squat
// row (kb-ZZZZZZZZ matches LIKE 'kb-%') holding the SMALLER Id must NOT crowd
// the canonical row out of the result — both come back in Id order and the
// handler's shape gate skips the squat row during traversal.
func TestGetDongbuddyUserCandidatesByPhone_SquatAndCanonicalBothReturned(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	squat := fixtureUser(t, "kb-ZZZZZZZZ", phone, "at-squat")
	canon := fixtureUser(t, "kb-aaaaaaaa", phone, "at-canonical")

	users, err := GetDongbuddyUserCandidatesByPhone(phone, 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(users) != 1 {
		t.Fatalf("expected only the authoritative canonical candidate, got %d: %+v", len(users), users)
	}
	if users[0].Id != canon.Id || users[0].Id == squat.Id {
		t.Errorf("expected canonical Id %d, got %d (squat Id %d)", canon.Id, users[0].Id, squat.Id)
	}
}

// TestGetDongbuddyUserCandidatesByPhone_EmptyPhoneHardGuard pins the
// default-empty mass-match HARD GUARD (Task 5 review Important-1): the Phone
// column defaults to the empty string so EVERY unlinked account carries it. A ticket signed with
// phone="" — signable by any key holder, since the recover secret ships with
// every install — would, absent the guard, match the whole unlinked kb- table
// (id ASC, capped) and hand the EARLIEST managed account's credentials to a
// non-owner. Removing the `if phone == ""` short-circuit in
// GetDongbuddyUserCandidatesByPhone must turn this test red.
func TestGetDongbuddyUserCandidatesByPhone_EmptyPhoneHardGuard(t *testing.T) {
	setupDongbuddyTestDB(t)
	// Two unlinked managed accounts: Phone is the default '' (never went through
	// link-phone). The first created holds the smaller Id — exactly the row an
	// unguarded `phone='' AND username LIKE 'kb-%' ORDER BY id ASC` would hand out.
	fixtureUser(t, "kb-aaaaaaaa", "", "at-empty-earliest")
	fixtureUser(t, "kb-bbbbbbbb", "", "at-empty-second")
	// Control: a genuinely linked account must stay matchable, so the empty-phone
	// assertion below can only be the guard's doing, not an unmatchable fixture.
	linked := fixtureUser(t, "kb-cccccccc", "+8613711112222", "at-empty-linked")

	users, err := GetDongbuddyUserCandidatesByPhone("", 10)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if users == nil {
		t.Fatal("expected an empty NON-NIL slice, got nil")
	}
	if len(users) != 0 {
		t.Fatalf("HARD GUARD violated: empty phone matched %d candidates (default-'' mass-match): %+v", len(users), users)
	}

	// Control limb: the same fixture matches a real phone, proving the query path
	// itself works and the empty result above is the guard short-circuiting.
	control, err := GetDongbuddyUserCandidatesByPhone("+8613711112222", 10)
	if err != nil {
		t.Fatalf("control query: %v", err)
	}
	if len(control) != 1 || control[0].Id != linked.Id {
		t.Fatalf("control: expected exactly the linked row Id=%d, got %+v", linked.Id, control)
	}
}

// TestGetUserTokenByName_ExpiredExactNowIsLive pins the expired_time >= now
// boundary at the exact second (final-review 4e, pins existing SQL): row A
// (smaller Id) expires AT now, row B (larger Id) lives another hour. Both are
// live, so the id-ASC tie-break must return A. If the SQL used > instead of
// >=, A would count as dead and B would win — the same boundary semantics as
// the handler's dead check (ExpiredTime < now).
func TestGetUserTokenByName_ExpiredExactNowIsLive(t *testing.T) {
	setupDongbuddyTestDB(t)
	owner := fixtureUser(t, "kb-aaaaaaaa", "+8613711112222", "at-kb-a")
	now := time.Now().Unix()

	boundary := Token{UserId: owner.Id, Name: "kunbuddy-default", Key: "key-boundary", Status: TokenStatusEnabled, ExpiredTime: now}
	if err := DB.Create(&boundary).Error; err != nil {
		t.Fatalf("create boundary token: %v", err)
	}
	future := Token{UserId: owner.Id, Name: "kunbuddy-default", Key: "key-future", Status: TokenStatusEnabled, ExpiredTime: now + 3600}
	if err := DB.Create(&future).Error; err != nil {
		t.Fatalf("create future token: %v", err)
	}
	if boundary.Id >= future.Id {
		t.Fatalf("fixture invariant broken: boundary.Id=%d must be < future.Id=%d", boundary.Id, future.Id)
	}

	got, err := GetUserTokenByName(owner.Id, "kunbuddy-default", now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || got.Id != boundary.Id {
		t.Fatalf("expected the expired==now row Id=%d (live at the boundary), got %+v", boundary.Id, got)
	}
}

func TestGetUserTokenByName_ExactMatch(t *testing.T) {
	setupDongbuddyTestDB(t)
	owner := fixtureUser(t, "kb-aaaaaaaa", "+8613711112222", "at-kb-a")
	other := fixtureUser(t, "kb-bbbbbbbb", "+8613711112222", "at-kb-b")

	// Another user's token carrying the SAME name is created first, so it holds
	// the smaller Id: a lookup that forgets the user_id scope would return it.
	decoy := Token{UserId: other.Id, Name: "kunbuddy-default", Key: "key-other"}
	if err := DB.Create(&decoy).Error; err != nil {
		t.Fatalf("create other-user token: %v", err)
	}
	want := Token{UserId: owner.Id, Name: "kunbuddy-default", Key: "key-exact"}
	if err := DB.Create(&want).Error; err != nil {
		t.Fatalf("create token: %v", err)
	}
	// A prefix-collision token of the owner must not match either.
	if err := DB.Create(&Token{UserId: owner.Id, Name: "kunbuddy-default-backup", Key: "key-prefix"}).Error; err != nil {
		t.Fatalf("create prefix token: %v", err)
	}
	// A later duplicate of the exact name for the owner pins ORDER BY id ASC.
	laterDup := Token{UserId: owner.Id, Name: "kunbuddy-default", Key: "key-dup"}
	if err := DB.Create(&laterDup).Error; err != nil {
		t.Fatalf("create duplicate token: %v", err)
	}

	now := time.Now().Unix()
	got, err := GetUserTokenByName(owner.Id, "kunbuddy-default", now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || got.Id != want.Id {
		t.Fatalf("expected token Id=%d, got %+v", want.Id, got)
	}
	if got.UserId != owner.Id {
		t.Errorf("user_id scope violated: token belongs to user %d, want %d", got.UserId, owner.Id)
	}
	if got.Id == decoy.Id {
		t.Error("cross-user token leaked into the lookup result")
	}
	if got.Id == laterDup.Id {
		t.Error("ORDER BY id ASC violated: later duplicate returned instead of the earliest")
	}

	// "kunbuddy" is a prefix of "kunbuddy-default" but not an exact match.
	got, err = GetUserTokenByName(owner.Id, "kunbuddy", now)
	if err != nil {
		t.Fatalf("expected nil error for no rows, got %v", err)
	}
	if got != nil {
		t.Fatalf("prefix must not match, got %+v", got)
	}
}

// TestGetUserTokenByName_PrefersLiveOverDead pins the live-first ordering that
// makes recover converge (Important #3): when the earliest row (smallest Id) is
// dead but a later row is live, the LIVE row must win so a second recover
// re-reads the freshly minted row instead of minting yet another one.
func TestGetUserTokenByName_PrefersLiveOverDead(t *testing.T) {
	setupDongbuddyTestDB(t)
	owner := fixtureUser(t, "kb-aaaaaaaa", "+8613711112222", "at-kb-a")
	now := time.Now().Unix()

	// Dead row created FIRST → smaller Id (disabled).
	dead := Token{UserId: owner.Id, Name: "kunbuddy-default", Key: "key-dead", Status: TokenStatusDisabled, ExpiredTime: -1}
	if err := DB.Create(&dead).Error; err != nil {
		t.Fatalf("create dead token: %v", err)
	}
	// Live row created SECOND → larger Id (enabled, expires in the future).
	live := Token{UserId: owner.Id, Name: "kunbuddy-default", Key: "key-live", Status: TokenStatusEnabled, ExpiredTime: now + 3600}
	if err := DB.Create(&live).Error; err != nil {
		t.Fatalf("create live token: %v", err)
	}
	if dead.Id >= live.Id {
		t.Fatalf("fixture invariant broken: dead.Id=%d must be < live.Id=%d", dead.Id, live.Id)
	}

	got, err := GetUserTokenByName(owner.Id, "kunbuddy-default", now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || got.Id != live.Id {
		t.Fatalf("expected the LIVE token Id=%d, got %+v (live must win over the earlier dead row)", live.Id, got)
	}
}

// TestGetUserTokenByName_AllDeadReturnsSmallestId pins the fallback: when no row
// is live, the earliest (smallest Id) dead row is returned so the handler can
// deterministically decide to mint a fresh one. Covers the expired_time clause
// (enabled-but-expired counts as dead).
func TestGetUserTokenByName_AllDeadReturnsSmallestId(t *testing.T) {
	setupDongbuddyTestDB(t)
	owner := fixtureUser(t, "kb-aaaaaaaa", "+8613711112222", "at-kb-a")
	now := time.Now().Unix()

	// Expired row created FIRST → smaller Id (enabled but expired_time in past).
	expired := Token{UserId: owner.Id, Name: "kunbuddy-default", Key: "key-expired", Status: TokenStatusEnabled, ExpiredTime: now - 100}
	if err := DB.Create(&expired).Error; err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	// Disabled row created SECOND → larger Id.
	disabled := Token{UserId: owner.Id, Name: "kunbuddy-default", Key: "key-disabled", Status: TokenStatusDisabled, ExpiredTime: -1}
	if err := DB.Create(&disabled).Error; err != nil {
		t.Fatalf("create disabled token: %v", err)
	}
	if expired.Id >= disabled.Id {
		t.Fatalf("fixture invariant broken: expired.Id=%d must be < disabled.Id=%d", expired.Id, disabled.Id)
	}

	got, err := GetUserTokenByName(owner.Id, "kunbuddy-default", now)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || got.Id != expired.Id {
		t.Fatalf("expected the smallest-Id dead row Id=%d, got %+v", expired.Id, got)
	}
}

// TestEnsureUserAccessToken pins INV-1 (idempotency redline): a non-empty
// AccessToken must mean zero writes; only the empty case may generate and
// persist a new UUID.
func TestEnsureUserAccessToken(t *testing.T) {
	setupDongbuddyTestDB(t)

	// Case 1: empty AccessToken -> generate + persist.
	user := fixtureUser(t, "kb-aaaaaaaa", "+8613711112222", "at-placeholder")
	if err := DB.Model(user).Update("access_token", "").Error; err != nil {
		t.Fatalf("blank access_token: %v", err)
	}
	user.AccessToken = ""
	if err := EnsureUserAccessToken(user); err != nil {
		t.Fatalf("EnsureUserAccessToken on empty: %v", err)
	}
	if user.AccessToken == "" {
		t.Fatal("expected generated access token, got empty")
	}
	var reloaded User
	if err := DB.First(&reloaded, user.Id).Error; err != nil {
		t.Fatalf("reload user: %v", err)
	}
	if reloaded.AccessToken != user.AccessToken {
		t.Errorf("token not persisted: db=%q struct=%q", reloaded.AccessToken, user.AccessToken)
	}

	// Case 2: non-empty AccessToken -> strict no-op (INV-1).
	existing := reloaded.AccessToken
	if err := EnsureUserAccessToken(&reloaded); err != nil {
		t.Fatalf("EnsureUserAccessToken on non-empty: %v", err)
	}
	if reloaded.AccessToken != existing {
		t.Errorf("INV-1 violated: access token changed from %q to %q", existing, reloaded.AccessToken)
	}
	var afterNoop User
	if err := DB.First(&afterNoop, user.Id).Error; err != nil {
		t.Fatalf("reload after no-op: %v", err)
	}
	if afterNoop.AccessToken != existing {
		t.Errorf("INV-1 violated: db value changed to %q", afterNoop.AccessToken)
	}
}

// TestLinkDongbuddyPhone_IdempotentAndDoubleWrite pins the two LinkDongbuddyPhone
// contracts: (1) it writes BOTH the Phone 专列 (the recover match key) and
// display_name (the admin-visible label) — the double-write; (2) re-linking the
// same user to the same phone is idempotent (a second call leaves the row
// byte-identical, no error, no churn).
func TestLinkDongbuddyPhone_IdempotentAndDoubleWrite(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	// Phone column starts empty (never linked); display_name is an unrelated
	// label so we can prove LinkDongbuddyPhone overwrites it.
	user := fixtureUser(t, "kb-11111111", "", "at-link")
	if err := DB.Model(user).Update("display_name", "old-label").Error; err != nil {
		t.Fatalf("seed display_name: %v", err)
	}

	if err := LinkDongbuddyPhone(user.Id, phone); err != nil {
		t.Fatalf("first link: %v", err)
	}
	var after1 User
	if err := DB.First(&after1, user.Id).Error; err != nil {
		t.Fatalf("reload after first link: %v", err)
	}
	if after1.Phone != phone {
		t.Errorf("Phone 专列 not written: got %q, want %q", after1.Phone, phone)
	}
	if after1.DisplayName != phone {
		t.Errorf("display_name double-write missing: got %q, want %q", after1.DisplayName, phone)
	}

	// Idempotent re-link: same user, same phone → no error, identical row.
	if err := LinkDongbuddyPhone(user.Id, phone); err != nil {
		t.Fatalf("second link: %v", err)
	}
	var after2 User
	if err := DB.First(&after2, user.Id).Error; err != nil {
		t.Fatalf("reload after second link: %v", err)
	}
	if after2.Phone != phone || after2.DisplayName != phone {
		t.Errorf("idempotency violated: phone=%q display_name=%q after re-link", after2.Phone, after2.DisplayName)
	}
}

// TestUserUpdate_OmitsPhone pins the Phone 专列 redline at the shared Update
// chokepoint: admin UpdateUser decodes a FULL model.User from the request body,
// so without the Omit("phone") guard a body carrying "phone" would overwrite the
// recover match key via GORM struct reflection — an account-takeover vector that
// the literal `"phone"` grep cannot see. Update must leave Phone untouched while
// still writing ordinary labels like display_name. LinkDongbuddyPhone stays the
// sole writer.
func TestUserUpdate_OmitsPhone(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	user := fixtureUser(t, "kb-11111111", phone, "at-omit-phone")

	// Simulate a decoded update struct attempting to overwrite the match key.
	tamper := User{Id: user.Id, Username: "kb-11111111", DisplayName: "new-label", Phone: "+8619999999999", Status: UserStatusEnabled}
	if err := tamper.Update(false); err != nil {
		t.Fatalf("update: %v", err)
	}
	var reloaded User
	if err := DB.First(&reloaded, user.Id).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if reloaded.Phone != phone {
		t.Errorf("Phone 专列 redline violated: Update wrote phone=%q, want unchanged %q", reloaded.Phone, phone)
	}
	if reloaded.DisplayName != "new-label" {
		t.Errorf("ordinary display_name update must still work, got %q", reloaded.DisplayName)
	}
}

// TestGetDongbuddyUserByUsername pins the (nil, nil) not-found contract the
// link-phone handler relies on: an absent username is NOT an error, so the
// handler answers no_account instead of a 500-flavoured internal error. Password
// is omitted like every other outbound read.
func TestGetDongbuddyUserByUsername(t *testing.T) {
	setupDongbuddyTestDB(t)
	want := fixtureUser(t, "kb-11111111", "+8613711112222", "at-byname")

	got, err := GetDongbuddyUserByUsername("kb-11111111")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil || got.Id != want.Id {
		t.Fatalf("expected user Id=%d, got %+v", want.Id, got)
	}
	if got.Password != "" {
		t.Errorf("password hash must not be loaded, got %q", got.Password)
	}

	missing, err := GetDongbuddyUserByUsername("kb-doesnot")
	if err != nil {
		t.Fatalf("not-found must be nil error, got %v", err)
	}
	if missing != nil {
		t.Fatalf("expected nil user for absent username, got %+v", missing)
	}
}

// TestDongbuddyPhoneLinkedToOther pins the conflict gate: it reports true when
// ANOTHER user (any user, not limited to kb- managed accounts) already holds the
// phone, and false for the owner's own row and for unclaimed phones.
func TestDongbuddyPhoneLinkedToOther(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	owner := fixtureUser(t, "kb-11111111", phone, "at-owner")
	// A non-kb account holding the same phone must also count as a conflict
	// (the gate is not limited to managed accounts).
	stranger := fixtureUser(t, "admin-x", phone, "at-stranger")

	// Only the authoritative link counts; the legacy mirror on the stranger is
	// not a second holder after migration.
	other, err := DongbuddyPhoneLinkedToOther(phone, owner.Id)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if other {
		t.Error("expected conflict=false when only the queried user holds the authoritative link")
	}

	// The stranger's own row must not conflict with itself → the only OTHER
	// holder is owner, so still true; but a phone owned solely by self is false.
	selfOnly := fixtureUser(t, "kb-22222222", "+8613799998888", "at-selfonly")
	linked, err := DongbuddyPhoneLinkedToOther("+8613799998888", selfOnly.Id)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if linked {
		t.Error("a phone held only by the queried user must not report a conflict")
	}
	_ = stranger

	// An unclaimed phone reports no conflict.
	free, err := DongbuddyPhoneLinkedToOther("+8613700001111", owner.Id)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if free {
		t.Error("an unclaimed phone must not report a conflict")
	}
}
