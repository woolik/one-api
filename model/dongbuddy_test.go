package model

import (
	"testing"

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
	t.Cleanup(func() { _ = sqlDB.Close() })
	DB = db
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

// TestGetEarliestDongbuddyUserByPhone_SkipsNonKbAndPicksSmallestId pins the
// kb- filter security redline: a colliding non-managed account (same phone in
// display_name, smaller Id) must NEVER be adopted; among kb- accounts the
// earliest registered (smallest Id) wins.
func TestGetEarliestDongbuddyUserByPhone_SkipsNonKbAndPicksSmallestId(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	// Colliding stranger account, gets the SMALLER Id on purpose.
	stranger := fixtureUser(t, "admin-x", phone, "at-stranger")
	// Later-registered managed account, the expected winner.
	first := fixtureUser(t, "kb-aaaaaaaa", phone, "at-kb-a")
	fixtureUser(t, "kb-bbbbbbbb", phone, "at-kb-b")
	// Same-prefix managed account under a different phone must not interfere.
	fixtureUser(t, "kb-cccccccc", "+8613799998888", "at-kb-c")

	user, err := GetEarliestDongbuddyUserByPhone(phone)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user == nil {
		t.Fatal("expected a user, got nil")
	}
	if user.Id != first.Id {
		t.Errorf("expected kb-aaaaaaaa (Id=%d), got Id=%d username=%q", first.Id, user.Id, user.Username)
	}
	if user.Username != "kb-aaaaaaaa" {
		t.Errorf("expected username kb-aaaaaaaa, got %q", user.Username)
	}
	if user.Id == stranger.Id {
		t.Error("kb- filter redline violated: non kb- account was selected")
	}
}

// TestGetEarliestDongbuddyUserByPhone_DisplayNameExactMatch pins the equality
// on display_name: a managed account whose display name merely STARTS WITH the
// queried phone must not be adopted (a prefix LIKE would hand out the wrong
// account whenever one number is a prefix of another).
func TestGetEarliestDongbuddyUserByPhone_DisplayNameExactMatch(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	// Registered first, so a prefix-matching query would pick this one.
	longer := fixtureUser(t, "kb-zzzzzzzz", phone+"999", "at-kb-z")
	want := fixtureUser(t, "kb-aaaaaaaa", phone, "at-kb-a")

	user, err := GetEarliestDongbuddyUserByPhone(phone)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user == nil || user.Id != want.Id {
		t.Fatalf("expected user Id=%d, got %+v", want.Id, user)
	}
	if user.Id == longer.Id {
		t.Error("display_name must match exactly: prefix-colliding account was selected")
	}
	if user.DisplayName != phone {
		t.Errorf("expected display_name %q, got %q", phone, user.DisplayName)
	}
}

// TestGetEarliestDongbuddyUserByPhone_OmitsPasswordKeepsAccessToken pins the
// column selection: the password hash never reaches the recover handler, while
// access_token stays loaded so EnsureUserAccessToken can see a live token and
// keep its no-op (INV-1) instead of regenerating one.
func TestGetEarliestDongbuddyUserByPhone_OmitsPasswordKeepsAccessToken(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8613711112222"
	fixtureUser(t, "kb-aaaaaaaa", phone, "at-kb-a")

	user, err := GetEarliestDongbuddyUserByPhone(phone)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user == nil {
		t.Fatal("expected a user, got nil")
	}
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

func TestGetEarliestDongbuddyUserByPhone_NotFound(t *testing.T) {
	setupDongbuddyTestDB(t)
	fixtureUser(t, "admin-x", "+8613711112222", "at-stranger")
	// Managed accounts do exist, just under other phone numbers.
	fixtureUser(t, "kb-dddddddd", "+8613799998888", "at-kb-d")

	// No matching row must be (nil, nil), not an error: the Task 3 recover
	// handler answers found:false based on this contract.
	user, err := GetEarliestDongbuddyUserByPhone("+8613700001111")
	if err != nil {
		t.Fatalf("expected nil error for no rows, got %v", err)
	}
	if user != nil {
		t.Fatalf("expected nil user, got %+v", user)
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

	got, err := GetUserTokenByName(owner.Id, "kunbuddy-default")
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
	got, err = GetUserTokenByName(owner.Id, "kunbuddy")
	if err != nil {
		t.Fatalf("expected nil error for no rows, got %v", err)
	}
	if got != nil {
		t.Fatalf("prefix must not match, got %+v", got)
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
