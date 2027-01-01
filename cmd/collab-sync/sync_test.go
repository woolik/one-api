package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSyncUsersCreatesOnlyEnabledAccounts(t *testing.T) {
	client := &fakeDatabagClient{}
	state := &SyncState{Version: stateVersion, Mappings: make(map[int]SyncMapping)}
	users := []OneAPIUser{
		{ID: 1, Username: "enabled", Status: userStatusEnabled},
		{ID: 2, Username: "disabled", Status: 2},
	}

	result, err := syncUsers(context.Background(), users, client, state)
	if err != nil {
		t.Fatalf("syncUsers() error = %v", err)
	}
	if result.Created != 1 || result.Adopted != 0 {
		t.Fatalf("unexpected initial result: %+v", result)
	}
	if len(client.createdUsernames) != 1 || client.createdUsernames[0] != "oneapi-1" {
		t.Fatalf("unexpected created usernames: %v", client.createdUsernames)
	}
	if _, exists := state.Mappings[1]; !exists {
		t.Fatal("enabled user was not mapped")
	}
	if _, exists := state.Mappings[2]; exists {
		t.Fatal("disabled user should not be created")
	}
}

func TestSyncUsersDisablesAndReenablesMappedAccount(t *testing.T) {
	client := &fakeDatabagClient{
		accounts: []DatabagAccount{
			{AccountID: 101, GUID: "guid-101", Handle: "oneapi-1", Disabled: false},
		},
	}
	state := &SyncState{Version: stateVersion, Mappings: make(map[int]SyncMapping)}
	users := []OneAPIUser{{ID: 1, Username: "user", Status: userStatusEnabled}}

	if _, err := syncUsers(context.Background(), users, client, state); err != nil {
		t.Fatalf("initial syncUsers() error = %v", err)
	}
	if len(client.createdUsernames) != 0 {
		t.Fatalf("existing account should be adopted, got creates: %v", client.createdUsernames)
	}

	users[0].Status = 2
	if _, err := syncUsers(context.Background(), users, client, state); err != nil {
		t.Fatalf("disable syncUsers() error = %v", err)
	}
	if !client.accounts[0].Disabled {
		t.Fatal("mapped account was not disabled")
	}

	users[0].Status = userStatusEnabled
	if _, err := syncUsers(context.Background(), users, client, state); err != nil {
		t.Fatalf("enable syncUsers() error = %v", err)
	}
	if client.accounts[0].Disabled {
		t.Fatal("mapped account was not re-enabled")
	}
	if state.Mappings[1].DatabagAccountID != 101 {
		t.Fatalf("account ID was not preserved: %+v", state.Mappings[1])
	}
}

func TestStateStoreDoesNotPersistDatabagPasswords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store := NewStateStore(path)
	state := &SyncState{
		Version:  stateVersion,
		Mappings: map[int]SyncMapping{1: {OneAPIUserID: 1, DatabagGUID: "guid"}},
	}
	if err := store.Save(state); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	defer file.Close()
	var raw map[string]any
	if err := json.NewDecoder(file).Decode(&raw); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if _, exists := raw["password"]; exists {
		t.Fatal("state must not persist a Databag password")
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if loaded.Mappings[1].DatabagGUID != "guid" {
		t.Fatalf("state did not round-trip: %+v", loaded.Mappings[1])
	}
}

type fakeDatabagClient struct {
	accounts         []DatabagAccount
	createdUsernames []string
	nextAccountID    uint32
}

func (client *fakeDatabagClient) Authenticate(ctx context.Context) error {
	return nil
}

func (client *fakeDatabagClient) Accounts(ctx context.Context) ([]DatabagAccount, error) {
	return append([]DatabagAccount(nil), client.accounts...), nil
}

func (client *fakeDatabagClient) CreateAccount(ctx context.Context, username string) (DatabagProfile, error) {
	for _, account := range client.accounts {
		if account.Handle == username {
			return DatabagProfile{}, fmt.Errorf("account already exists")
		}
	}
	if client.nextAccountID == 0 {
		client.nextAccountID = 100
	}
	client.nextAccountID++
	account := DatabagAccount{
		AccountID: client.nextAccountID,
		GUID:      fmt.Sprintf("guid-%d", client.nextAccountID),
		Handle:    username,
	}
	client.accounts = append(client.accounts, account)
	client.createdUsernames = append(client.createdUsernames, username)
	return DatabagProfile{GUID: account.GUID, Handle: account.Handle}, nil
}

func (client *fakeDatabagClient) SetDisabled(ctx context.Context, accountID uint32, disabled bool) error {
	for index := range client.accounts {
		if client.accounts[index].AccountID == accountID {
			client.accounts[index].Disabled = disabled
			return nil
		}
	}
	return fmt.Errorf("account %d not found", accountID)
}
