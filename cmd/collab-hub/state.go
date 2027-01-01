package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const conversationStateVersion = 1

type ConversationState struct {
	Version       int                        `json:"version"`
	Conversations map[string]ConversationRow `json:"conversations"`
	SavedAt       time.Time                  `json:"savedAt"`
}

type ConversationRow struct {
	ID                   string    `json:"id"`
	OwnerUserID          int       `json:"ownerUserId"`
	RecipientUserID      int       `json:"recipientUserId"`
	OwnerDatabagGUID     string    `json:"ownerDatabagGuid"`
	RecipientDatabagGUID string    `json:"recipientDatabagGuid"`
	ChannelID            string    `json:"channelId"`
	TopicRevision        int64     `json:"topicRevision"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
}

type ConversationStore struct {
	path string
	mu   sync.RWMutex
}

func OpenConversationStore(path string) (*ConversationStore, error) {
	if path == "" {
		return nil, fmt.Errorf("conversation state path must not be empty")
	}
	store := &ConversationStore{path: path}
	if _, err := store.Load(); err != nil {
		return nil, err
	}
	return store, nil
}

func (store *ConversationStore) Load() (*ConversationState, error) {
	store.mu.RLock()
	defer store.mu.RUnlock()
	file, err := os.Open(store.path)
	if err != nil {
		if os.IsNotExist(err) {
			return &ConversationState{Version: conversationStateVersion, Conversations: map[string]ConversationRow{}}, nil
		}
		return nil, fmt.Errorf("open Collab Hub state: %w", err)
	}
	defer file.Close()

	var state ConversationState
	if err := json.NewDecoder(file).Decode(&state); err != nil {
		return nil, fmt.Errorf("decode Collab Hub state: %w", err)
	}
	if state.Version != conversationStateVersion {
		return nil, fmt.Errorf("unsupported Collab Hub state version %d", state.Version)
	}
	if state.Conversations == nil {
		state.Conversations = map[string]ConversationRow{}
	}
	return &state, nil
}

func (store *ConversationStore) Save(state *ConversationState) error {
	if state.Version != conversationStateVersion {
		return fmt.Errorf("cannot save unsupported Collab Hub state version %d", state.Version)
	}
	if state.Conversations == nil {
		state.Conversations = map[string]ConversationRow{}
	}
	state.SavedAt = time.Now().UTC()

	store.mu.Lock()
	defer store.mu.Unlock()
	directory := filepath.Dir(store.path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create Collab Hub state directory: %w", err)
	}
	file, err := os.CreateTemp(directory, ".collab-hub-state-*")
	if err != nil {
		return fmt.Errorf("create temporary Collab Hub state: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(state); err != nil {
		file.Close()
		return fmt.Errorf("encode Collab Hub state: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync Collab Hub state: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close Collab Hub state: %w", err)
	}
	if err := os.Chmod(tempPath, 0600); err != nil {
		return fmt.Errorf("restrict Collab Hub state: %w", err)
	}
	if err := os.Rename(tempPath, store.path); err != nil {
		return fmt.Errorf("replace Collab Hub state: %w", err)
	}
	return nil
}
