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
	if err := db.AutoMigrate(&User{}, &Token{}); err != nil {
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
// force-generate AccessToken/AffCode and record logs).
func fixtureUser(t *testing.T, username string, displayName string, accessToken string) *User {
	t.Helper()
	user := User{
		Username:    username,
		DisplayName: displayName,
		Password:    "hashed-" + username,
		AccessToken: accessToken,
		AffCode:     "aff-" + username,
		Status:      UserStatusEnabled,
	}
	if err := DB.Create(&user).Error; err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	return &user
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
	if len(users) != 2 {
		t.Fatalf("expected exactly 2 kb- candidates, got %d: %+v", len(users), users)
	}
	if users[0].Id != first.Id || users[1].Id != second.Id {
		t.Errorf("expected Id order [%d %d], got [%d %d]", first.Id, second.Id, users[0].Id, users[1].Id)
	}
	for _, u := range users {
		if u.Id == stranger.Id {
			t.Error("kb- filter redline violated: non kb- account appeared in candidates")
		}
	}
}

// TestGetDongbuddyUserCandidatesByPhone_DisplayNameExactMatch pins the equality
// on display_name: a managed account whose display name merely STARTS WITH the
// queried phone must not be a candidate (a prefix LIKE would hand out the wrong
// account whenever one number is a prefix of another).
func TestGetDongbuddyUserCandidatesByPhone_DisplayNameExactMatch(t *testing.T) {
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
		t.Error("display_name must match exactly: prefix-colliding account became a candidate")
	}
	if users[0].DisplayName != phone {
		t.Errorf("expected display_name %q, got %q", phone, users[0].DisplayName)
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
	if user.Username != "kb-aaaaaaaa" || user.DisplayName != phone {
		t.Errorf("other columns must stay loaded, got username=%q display_name=%q", user.Username, user.DisplayName)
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
	if len(users) != 10 {
		t.Fatalf("expected LIMIT 10 to cap the candidates, got %d", len(users))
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
	if len(users) != 2 {
		t.Fatalf("expected both rows as candidates, got %d: %+v", len(users), users)
	}
	if users[0].Id != squat.Id || users[1].Id != canon.Id {
		t.Errorf("expected [squat=%d canon=%d] in Id order, got [%d %d]", squat.Id, canon.Id, users[0].Id, users[1].Id)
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
