package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const stateVersion = 1

type SyncState struct {
	Version  int                 `json:"version"`
	Mappings map[int]SyncMapping `json:"mappings"`
	SavedAt  time.Time           `json:"savedAt"`
}

type SyncMapping struct {
	OneAPIUserID     int       `json:"oneApiUserId"`
	OneAPIUsername   string    `json:"oneApiUsername"`
	DatabagUsername  string    `json:"databagUsername"`
	DatabagAccountID uint32    `json:"databagAccountId"`
	DatabagGUID      string    `json:"databagGuid"`
	DatabagDisabled  bool      `json:"databagDisabled"`
	LastSyncedAt     time.Time `json:"lastSyncedAt"`
}

type StateStore struct {
	path string
}

func NewStateStore(path string) *StateStore {
	return &StateStore{path: path}
}

func (store *StateStore) Load() (*SyncState, error) {
	file, err := os.Open(store.path)
	if err != nil {
		if os.IsNotExist(err) {
			return &SyncState{Version: stateVersion, Mappings: make(map[int]SyncMapping)}, nil
		}
		return nil, fmt.Errorf("open Collab Sync state: %w", err)
	}
	defer file.Close()

	var state SyncState
	if err := json.NewDecoder(file).Decode(&state); err != nil {
		return nil, fmt.Errorf("decode Collab Sync state: %w", err)
	}
	if state.Version != stateVersion {
		return nil, fmt.Errorf("unsupported Collab Sync state version %d", state.Version)
	}
	if state.Mappings == nil {
		state.Mappings = make(map[int]SyncMapping)
	}
	return &state, nil
}

func (store *StateStore) Save(state *SyncState) error {
	if state.Version != stateVersion {
		return fmt.Errorf("cannot save unsupported Collab Sync state version %d", state.Version)
	}
	if state.Mappings == nil {
		state.Mappings = make(map[int]SyncMapping)
	}
	state.SavedAt = time.Now().UTC()

	directory := filepath.Dir(store.path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create Collab Sync state directory: %w", err)
	}
	file, err := os.CreateTemp(directory, ".collab-sync-state-*")
	if err != nil {
		return fmt.Errorf("create temporary Collab Sync state: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(state); err != nil {
		file.Close()
		return fmt.Errorf("encode Collab Sync state: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync Collab Sync state: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close Collab Sync state: %w", err)
	}
	if err := os.Chmod(tempPath, 0600); err != nil {
		return fmt.Errorf("restrict Collab Sync state: %w", err)
	}
	if err := os.Rename(tempPath, store.path); err != nil {
		return fmt.Errorf("replace Collab Sync state: %w", err)
	}
	return nil
}
