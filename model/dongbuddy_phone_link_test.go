package model

import (
	"testing"

	"github.com/songquanpeng/one-api/common/config"
)

func TestMigrateDongbuddyPhoneLinks_MergesForkedAccounts(t *testing.T) {
	setupDongbuddyTestDB(t)
	const phone = "+8615119728036"
	canonical := fixtureUser(t, "kb-519eaa73", phone, "at-canonical")
	source := fixtureUser(t, "kb-3d624f20", phone, "at-source")
	canonical.Quota = 1000
	canonical.UsedQuota = 200
	canonical.RequestCount = 7
	source.Quota = 300
	source.UsedQuota = 50
	source.RequestCount = 3
	if err := DB.Save(canonical).Error; err != nil {
		t.Fatalf("save canonical: %v", err)
	}
	if err := DB.Save(source).Error; err != nil {
		t.Fatalf("save source: %v", err)
	}
	sourceToken := Token{UserId: source.Id, Name: "source-key", Key: "source-key-value", Status: TokenStatusEnabled, ExpiredTime: -1}
	if err := DB.Create(&sourceToken).Error; err != nil {
		t.Fatalf("create source token: %v", err)
	}

	if err := MigrateDongbuddyPhoneLinks(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var link DongbuddyPhoneLink
	if err := DB.Where("phone = ?", phone).First(&link).Error; err != nil {
		t.Fatalf("find link: %v", err)
	}
	if link.UserId != canonical.Id {
		t.Fatalf("link user = %d, want %d", link.UserId, canonical.Id)
	}
	var merged User
	if err := DB.First(&merged, canonical.Id).Error; err != nil {
		t.Fatalf("find canonical: %v", err)
	}
	if merged.Quota != 1300 || merged.UsedQuota != 250 || merged.RequestCount != 10 {
		t.Fatalf("merged totals = quota:%d used:%d requests:%d, want 1300/250/10", merged.Quota, merged.UsedQuota, merged.RequestCount)
	}
	var forked User
	if err := DB.First(&forked, source.Id).Error; err != nil {
		t.Fatalf("find source: %v", err)
	}
	if forked.Status != UserStatusDeleted || forked.Phone != "" || forked.Quota != 0 || forked.UsedQuota != 0 {
		t.Fatalf("source must be zeroed and soft-deleted, got %+v", forked)
	}
	var movedToken Token
	if err := DB.First(&movedToken, sourceToken.Id).Error; err != nil {
		t.Fatalf("find moved token: %v", err)
	}
	if movedToken.UserId != canonical.Id {
		t.Fatalf("token user = %d, want %d", movedToken.UserId, canonical.Id)
	}
	var audits []*DongbuddyAccountMerge
	if err := DB.Find(&audits).Error; err != nil || len(audits) != 1 {
		t.Fatalf("expected one merge audit, err=%v len=%d", err, len(audits))
	}
}

func TestSyncDongbuddyAccount_SamePhoneReturnsCanonicalAccount(t *testing.T) {
	setupDongbuddyTestDB(t)
	config.DongbuddyNewUserGroup = "dongbuddy"
	t.Cleanup(func() { config.DongbuddyNewUserGroup = "default" })
	const phone = "+8613711112222"

	first, firstToken, err := SyncDongbuddyAccount(phone, "kb-11111111", "dongbuddy")
	if err != nil {
		t.Fatalf("first sync: %v", err)
	}
	second, secondToken, err := SyncDongbuddyAccount(phone, "kb-22222222", "dongbuddy")
	if err != nil {
		t.Fatalf("second sync: %v", err)
	}

	if second.Id != first.Id || second.Username != first.Username {
		t.Fatalf("second sync user = %s/%d, want %s/%d", second.Username, second.Id, first.Username, first.Id)
	}
	if secondToken.Key != firstToken.Key {
		t.Fatalf("second sync changed token key")
	}
	var count int64
	if err := DB.Model(&DongbuddyPhoneLink{}).Where("phone = ?", phone).Count(&count).Error; err != nil {
		t.Fatalf("count links: %v", err)
	}
	if count != 1 {
		t.Fatalf("phone links = %d, want 1", count)
	}
	if first.Group != "dongbuddy" {
		t.Fatalf("group = %q, want dongbuddy", first.Group)
	}
}
