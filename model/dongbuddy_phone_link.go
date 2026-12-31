package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/songquanpeng/one-api/common"
	"github.com/songquanpeng/one-api/common/config"
	"github.com/songquanpeng/one-api/common/helper"
	"github.com/songquanpeng/one-api/common/logger"
	"github.com/songquanpeng/one-api/common/random"
	"gorm.io/gorm"
)

var ErrDongbuddyPhoneConflict = errors.New("dongbuddy phone already linked")

type DongbuddyPhoneLink struct {
	Phone     string    `gorm:"primaryKey;type:varchar(20)" json:"phone"`
	UserId    int       `gorm:"uniqueIndex;not null" json:"user_id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type DongbuddyAccountMerge struct {
	Id                 int        `json:"id"`
	Phone              string     `gorm:"type:varchar(20);index" json:"phone"`
	CanonicalUserId    int        `gorm:"index;not null" json:"canonical_user_id"`
	SourceUserId       int        `gorm:"index;not null" json:"source_user_id"`
	Quota              int64      `json:"quota"`
	UsedQuota          int64      `json:"used_quota"`
	RequestCount       int        `json:"request_count"`
	MovedTokenIds      string     `gorm:"type:text" json:"moved_token_ids"`
	CacheInvalidatedAt *time.Time `json:"cache_invalidated_at"`
	CreatedAt          time.Time  `json:"created_at"`
}

func DongbuddyDeriveUsername(installId string) (string, bool) {
	stripped := strings.ToLower(strings.ReplaceAll(installId, "-", ""))
	if len(stripped) < 8 {
		return "", false
	}
	return "kb-" + stripped[:8], true
}

func SyncDongbuddyAccount(phone, username, group string) (*User, *Token, error) {
	if phone == "" || username == "" {
		return nil, nil, errors.New("dongbuddy sync requires phone and username")
	}

	var user *User
	var token *Token
	err := DB.Transaction(func(tx *gorm.DB) error {
		var link DongbuddyPhoneLink
		err := tx.Where("phone = ?", phone).First(&link).Error
		if err == nil {
			user, err = getUserForDongbuddySync(tx, link.UserId)
			if err != nil {
				return err
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		} else {
			var existing User
			err = tx.Where("username = ?", username).First(&existing).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				user, err = createDongbuddyUser(tx, phone, username, group)
				if err != nil {
					return err
				}
			} else if err != nil {
				return err
			} else {
				user, err = getUserForDongbuddySync(tx, existing.Id)
				if err != nil {
					return err
				}
			}

			if err := tx.Where("user_id = ?", user.Id).Delete(&DongbuddyPhoneLink{}).Error; err != nil {
				return err
			}
			link = DongbuddyPhoneLink{Phone: phone, UserId: user.Id}
			if err := tx.Create(&link).Error; err != nil {
				if isDongbuddyDuplicateError(err) {
					return ErrDongbuddyPhoneConflict
				}
				return err
			}
		}

		if err := tx.Model(&User{}).Where("id = ?", user.Id).
			Updates(map[string]interface{}{"phone": phone, "display_name": phone}).Error; err != nil {
			return err
		}
		if user.AccessToken == "" {
			user.AccessToken = random.GetUUID()
			if err := tx.Model(&User{}).Where("id = ?", user.Id).
				Update("access_token", user.AccessToken).Error; err != nil {
				return err
			}
		}

		token, err = ensureDongbuddyDefaultToken(tx, user.Id)
		return err
	})
	if errors.Is(err, ErrDongbuddyPhoneConflict) {
		var link DongbuddyPhoneLink
		if findErr := DB.Where("phone = ?", phone).First(&link).Error; findErr != nil {
			return nil, nil, err
		}
		conflictUser, userErr := getUserForDongbuddySync(DB, link.UserId)
		if userErr != nil {
			return nil, nil, err
		}
		conflictToken, tokenErr := ensureDongbuddyDefaultToken(DB, conflictUser.Id)
		if tokenErr != nil {
			return nil, nil, tokenErr
		}
		return conflictUser, conflictToken, nil
	}
	return user, token, err
}

func getUserForDongbuddySync(db *gorm.DB, userId int) (*User, error) {
	var user User
	if err := db.Omit("password").Where("id = ?", userId).First(&user).Error; err != nil {
		return nil, err
	}
	if user.Status != UserStatusEnabled {
		return nil, fmt.Errorf("dongbuddy account %d is not enabled", userId)
	}
	return &user, nil
}

func createDongbuddyUser(tx *gorm.DB, phone, username, group string) (*User, error) {
	password, err := common.Password2Hash(random.GetRandomString(16))
	if err != nil {
		return nil, err
	}
	if group == "" {
		group = config.DongbuddyNewUserGroup
	}
	user := &User{
		Username:    username,
		Password:    password,
		DisplayName: phone,
		Phone:       phone,
		Role:        RoleCommonUser,
		Status:      UserStatusEnabled,
		AccessToken: random.GetUUID(),
		Quota:       config.QuotaForNewUser,
		Group:       group,
		AffCode:     random.GetRandomString(4),
	}
	if err := tx.Create(user).Error; err != nil {
		return nil, err
	}
	return user, nil
}

func ensureDongbuddyDefaultToken(db *gorm.DB, userId int) (*Token, error) {
	now := helper.GetTimestamp()
	var token Token
	err := db.Where("user_id = ? AND name = ?", userId, "kunbuddy-default").
		Order(fmt.Sprintf("CASE WHEN status = %d AND (expired_time = -1 OR expired_time >= %d) THEN 0 ELSE 1 END, id ASC", TokenStatusEnabled, now)).
		First(&token).Error
	if err != nil {
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
		token = Token{
			UserId:         userId,
			Name:           "kunbuddy-default",
			Key:            random.GenerateKey(),
			Status:         TokenStatusEnabled,
			CreatedTime:    now,
			AccessedTime:   now,
			ExpiredTime:    -1,
			RemainQuota:    0,
			UnlimitedQuota: true,
		}
		if err := db.Create(&token).Error; err != nil {
			return nil, err
		}
		return &token, nil
	}
	if token.Status != TokenStatusEnabled || (token.ExpiredTime != -1 && token.ExpiredTime < now) {
		updates := map[string]interface{}{
			"status":          TokenStatusEnabled,
			"expired_time":    -1,
			"unlimited_quota": true,
		}
		if err := db.Model(&Token{}).Where("id = ?", token.Id).Updates(updates).Error; err != nil {
			return nil, err
		}
	}
	return &token, nil
}

func isDongbuddyDuplicateError(err error) bool {
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "duplicate") ||
		strings.Contains(strings.ToLower(err.Error()), "unique constraint")
}

func MigrateDongbuddyPhoneLinks() error {
	return DB.Transaction(func(tx *gorm.DB) error {
		var users []*User
		if err := tx.Where("phone <> ? AND status <> ?", "", UserStatusDeleted).
			Order("id ASC").Find(&users).Error; err != nil {
			return err
		}

		grouped := make(map[string][]*User)
		for _, user := range users {
			grouped[user.Phone] = append(grouped[user.Phone], user)
		}

		for phone, candidates := range grouped {
			var link DongbuddyPhoneLink
			linkErr := tx.Where("phone = ?", phone).First(&link).Error
			linkMissing := errors.Is(linkErr, gorm.ErrRecordNotFound)
			if linkErr != nil && !linkMissing {
				return linkErr
			}

			canonical := chooseDongbuddyCanonical(candidates)
			if !linkMissing {
				var linkedUser User
				linkedUserErr := tx.First(&linkedUser, "id = ?", link.UserId).Error
				if errors.Is(linkedUserErr, gorm.ErrRecordNotFound) {
					if err := tx.Where("phone = ?", phone).Delete(&DongbuddyPhoneLink{}).Error; err != nil {
						return err
					}
					linkMissing = true
				} else if linkedUserErr != nil {
					return linkedUserErr
				} else if linkedUser.Status != UserStatusEnabled {
					logger.SysWarnf("dongbuddy phone %s is linked to disabled user %d; skip migration", phone, link.UserId)
					continue
				} else {
					canonical = &linkedUser
				}
			}

			if linkMissing {
				canonical = chooseDongbuddyCanonical(candidates)
			}
			if canonical == nil || canonical.Status != UserStatusEnabled {
				logger.SysWarnf("dongbuddy phone %s has no enabled canonical account; skip migration", phone)
				continue
			}

			for _, source := range candidates {
				if source.Id == canonical.Id {
					continue
				}
				if err := mergeDongbuddyUser(tx, phone, canonical, source); err != nil {
					return err
				}
			}

			if linkMissing {
				link = DongbuddyPhoneLink{Phone: phone, UserId: canonical.Id}
				if err := tx.Create(&link).Error; err != nil {
					if !isDongbuddyDuplicateError(err) {
						return err
					}
				}
			} else if link.UserId != canonical.Id {
				if err := tx.Model(&DongbuddyPhoneLink{}).Where("phone = ?", phone).
					Update("user_id", canonical.Id).Error; err != nil {
					return err
				}
			}
			if err := tx.Model(&User{}).Where("id = ?", canonical.Id).
				Updates(map[string]interface{}{"phone": phone, "display_name": phone}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func chooseDongbuddyCanonical(users []*User) *User {
	var canonical *User
	for _, user := range users {
		if user.Status != UserStatusEnabled || !strings.HasPrefix(user.Username, "kb-") {
			continue
		}
		if canonical == nil ||
			user.Quota+user.UsedQuota > canonical.Quota+canonical.UsedQuota ||
			(user.Quota+user.UsedQuota == canonical.Quota+canonical.UsedQuota && user.Id < canonical.Id) {
			canonical = user
		}
	}
	if canonical != nil {
		return canonical
	}
	for _, user := range users {
		if user.Status == UserStatusEnabled && (canonical == nil || user.Id < canonical.Id) {
			canonical = user
		}
	}
	return canonical
}

func mergeDongbuddyUser(tx *gorm.DB, phone string, canonical, source *User) error {
	var tokenIds []int
	if err := tx.Model(&Token{}).Where("user_id = ?", source.Id).Pluck("id", &tokenIds).Error; err != nil {
		return err
	}

	if err := tx.Model(&User{}).Where("id = ?", canonical.Id).Updates(map[string]interface{}{
		"quota":         gorm.Expr("quota + ?", source.Quota),
		"used_quota":    gorm.Expr("used_quota + ?", source.UsedQuota),
		"request_count": gorm.Expr("request_count + ?", source.RequestCount),
	}).Error; err != nil {
		return err
	}
	if err := tx.Model(&Token{}).Where("user_id = ?", source.Id).Update("user_id", canonical.Id).Error; err != nil {
		return err
	}
	if err := tx.Model(&User{}).Where("id = ?", source.Id).Updates(map[string]interface{}{
		"phone":         "",
		"status":        UserStatusDeleted,
		"quota":         0,
		"used_quota":    0,
		"request_count": 0,
	}).Error; err != nil {
		return err
	}
	if err := tx.Where("user_id = ?", source.Id).Delete(&DongbuddyPhoneLink{}).Error; err != nil {
		return err
	}

	encodedTokenIds, err := json.Marshal(tokenIds)
	if err != nil {
		return err
	}
	audit := DongbuddyAccountMerge{
		Phone:           phone,
		CanonicalUserId: canonical.Id,
		SourceUserId:    source.Id,
		Quota:           source.Quota,
		UsedQuota:       source.UsedQuota,
		RequestCount:    source.RequestCount,
		MovedTokenIds:   string(encodedTokenIds),
	}
	if err := tx.Create(&audit).Error; err != nil {
		return err
	}
	logger.SysLogf("[dongbuddy-migrate] merged user=%s into user=%s phone=%s tokens=%d",
		source.Username, canonical.Username, phone, len(tokenIds))
	return nil
}

func InvalidateDongbuddyAccountCaches() error {
	if !common.RedisEnabled {
		return nil
	}
	var audits []*DongbuddyAccountMerge
	if err := DB.Where("cache_invalidated_at IS NULL").Find(&audits).Error; err != nil {
		return err
	}
	for _, audit := range audits {
		keys := []string{
			fmt.Sprintf("user_quota:%d", audit.SourceUserId),
			fmt.Sprintf("user_quota:%d", audit.CanonicalUserId),
			fmt.Sprintf("user_used_quota:%d", audit.SourceUserId),
			fmt.Sprintf("user_used_quota:%d", audit.CanonicalUserId),
			fmt.Sprintf("user_group:%d", audit.SourceUserId),
			fmt.Sprintf("user_group:%d", audit.CanonicalUserId),
			fmt.Sprintf("user_enabled:%d", audit.SourceUserId),
			fmt.Sprintf("user_enabled:%d", audit.CanonicalUserId),
		}
		var tokenIds []int
		if audit.MovedTokenIds != "" {
			if err := json.Unmarshal([]byte(audit.MovedTokenIds), &tokenIds); err != nil {
				return err
			}
		}
		if len(tokenIds) > 0 {
			var tokens []*Token
			if err := DB.Select("`key`").Where("id IN ?", tokenIds).Find(&tokens).Error; err != nil {
				return err
			}
			for _, token := range tokens {
				keys = append(keys, fmt.Sprintf("token:%s", token.Key))
			}
		}
		for _, key := range keys {
			if err := common.RedisDel(key); err != nil {
				return err
			}
		}
		now := time.Now()
		if err := DB.Model(&DongbuddyAccountMerge{}).Where("id = ?", audit.Id).
			Update("cache_invalidated_at", now).Error; err != nil {
			return err
		}
	}
	return nil
}
