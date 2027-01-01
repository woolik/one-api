package main

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

type SyncResult struct {
	Adopted  int
	Created  int
	Disabled int
	Enabled  int
	Removed  int
}

func synchronize(ctx context.Context, source UserSource, client DatabagClient, store *StateStore, state *SyncState) error {
	users, err := source.Users(ctx)
	if err != nil {
		return err
	}
	result, err := syncUsers(ctx, users, client, state)
	if err != nil {
		return err
	}
	if err := store.Save(state); err != nil {
		return err
	}
	fmt.Printf(
		"sync completed: users=%d mappings=%d adopted=%d created=%d disabled=%d enabled=%d removed=%d\n",
		len(users), len(state.Mappings), result.Adopted, result.Created, result.Disabled, result.Enabled, result.Removed,
	)
	return nil
}

func syncUsers(ctx context.Context, users []OneAPIUser, client DatabagClient, state *SyncState) (*SyncResult, error) {
	if err := client.Authenticate(ctx); err != nil {
		return nil, err
	}

	accounts, err := client.Accounts(ctx)
	if err != nil {
		return nil, err
	}
	accountIndexes := indexAccounts(accounts)

	usersByID := make(map[int]OneAPIUser, len(users))
	for _, user := range users {
		usersByID[user.ID] = user
	}

	result := &SyncResult{}
	created := false
	for _, user := range users {
		username := databagUsername(user.ID)
		mapping, exists := state.Mappings[user.ID]
		if !exists {
			account, found := accountIndexes.byUsername[username]
			if found {
				mapping = mappingFromAccount(user, account)
				state.Mappings[user.ID] = mapping
				result.Adopted++
			} else if user.Status != userStatusEnabled {
				continue
			} else {
				profile, err := client.CreateAccount(ctx, username)
				if err != nil {
					return nil, fmt.Errorf("create Databag account for one-api user %d: %w", user.ID, err)
				}
				mapping = mappingFromProfile(user, username, profile)
				state.Mappings[user.ID] = mapping
				result.Created++
				created = true
			}
		} else {
			mapping.OneAPIUsername = user.Username
			mapping.DatabagUsername = username
			if account, found := findAccount(accountIndexes, mapping); found {
				mapping.DatabagAccountID = account.AccountID
				mapping.DatabagGUID = account.GUID
				mapping.DatabagDisabled = account.Disabled
			} else if user.Status != userStatusEnabled {
				delete(state.Mappings, user.ID)
				result.Removed++
				continue
			} else {
				profile, err := client.CreateAccount(ctx, username)
				if err != nil {
					return nil, fmt.Errorf("recreate Databag account for one-api user %d: %w", user.ID, err)
				}
				mapping = mappingFromProfile(user, username, profile)
				state.Mappings[user.ID] = mapping
				result.Created++
				created = true
			}
			state.Mappings[user.ID] = mapping
		}
	}

	if created {
		accounts, err = client.Accounts(ctx)
		if err != nil {
			return nil, err
		}
		accountIndexes = indexAccounts(accounts)
	}

	for userID, mapping := range state.Mappings {
		user, userFound := usersByID[userID]
		desiredDisabled := !userFound || user.Status != userStatusEnabled
		account, accountFound := findAccount(accountIndexes, mapping)
		if !accountFound {
			if desiredDisabled {
				delete(state.Mappings, userID)
				result.Removed++
				continue
			}
			return nil, fmt.Errorf("Databag account for one-api user %d is missing after creation", userID)
		}

		if desiredDisabled != account.Disabled {
			if err := client.SetDisabled(ctx, account.AccountID, desiredDisabled); err != nil {
				return nil, fmt.Errorf("set Databag account status for one-api user %d: %w", userID, err)
			}
			if desiredDisabled {
				result.Disabled++
			} else {
				result.Enabled++
			}
			account.Disabled = desiredDisabled
		}

		mapping.DatabagAccountID = account.AccountID
		mapping.DatabagGUID = account.GUID
		mapping.DatabagDisabled = account.Disabled
		mapping.LastSyncedAt = nowUTC()
		state.Mappings[userID] = mapping
	}

	return result, nil
}

type accountIndexes struct {
	byID       map[uint32]DatabagAccount
	byGUID     map[string]DatabagAccount
	byUsername map[string]DatabagAccount
}

func indexAccounts(accounts []DatabagAccount) accountIndexes {
	indexes := accountIndexes{
		byID:       make(map[uint32]DatabagAccount, len(accounts)),
		byGUID:     make(map[string]DatabagAccount, len(accounts)),
		byUsername: make(map[string]DatabagAccount, len(accounts)),
	}
	for _, account := range accounts {
		indexes.byID[account.AccountID] = account
		if account.GUID != "" {
			indexes.byGUID[account.GUID] = account
		}
		if account.Handle != "" {
			indexes.byUsername[account.Handle] = account
		}
	}
	return indexes
}

func findAccount(indexes accountIndexes, mapping SyncMapping) (DatabagAccount, bool) {
	if mapping.DatabagAccountID != 0 {
		if account, found := indexes.byID[mapping.DatabagAccountID]; found {
			return account, true
		}
	}
	if mapping.DatabagGUID != "" {
		if account, found := indexes.byGUID[mapping.DatabagGUID]; found {
			return account, true
		}
	}
	if mapping.DatabagUsername != "" {
		if account, found := indexes.byUsername[mapping.DatabagUsername]; found {
			return account, true
		}
	}
	return DatabagAccount{}, false
}

func databagUsername(userID int) string {
	return "oneapi-" + strconv.Itoa(userID)
}

func nowUTC() time.Time {
	return time.Now().UTC()
}

func mappingFromAccount(user OneAPIUser, account DatabagAccount) SyncMapping {
	return SyncMapping{
		OneAPIUserID:     user.ID,
		OneAPIUsername:   user.Username,
		DatabagUsername:  account.Handle,
		DatabagAccountID: account.AccountID,
		DatabagGUID:      account.GUID,
		DatabagDisabled:  account.Disabled,
		LastSyncedAt:     nowUTC(),
	}
}

func mappingFromProfile(user OneAPIUser, username string, profile DatabagProfile) SyncMapping {
	return SyncMapping{
		OneAPIUserID:    user.ID,
		OneAPIUsername:  user.Username,
		DatabagUsername: username,
		DatabagGUID:     profile.GUID,
		LastSyncedAt:    nowUTC(),
	}
}
