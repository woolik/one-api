package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	_ "github.com/mattn/go-sqlite3"
)

type RosterDirectory interface {
	ContactNames(ctx context.Context) (map[string]string, error)
}

type noopRosterDirectory struct{}

func (noopRosterDirectory) ContactNames(context.Context) (map[string]string, error) {
	return map[string]string{}, nil
}

type SQLiteRosterDirectory struct {
	db *sql.DB
}

func NewSQLiteRosterDirectory(path string) (*SQLiteRosterDirectory, error) {
	uri := (&url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(path),
		RawQuery: "mode=ro",
	}).String()
	db, err := sql.Open("sqlite3", uri)
	if err != nil {
		return nil, fmt.Errorf("open roster database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect roster database: %w", err)
	}
	return &SQLiteRosterDirectory{db: db}, nil
}

func (directory *SQLiteRosterDirectory) Close() error {
	if directory == nil || directory.db == nil {
		return nil
	}
	return directory.db.Close()
}

func (directory *SQLiteRosterDirectory) ContactNames(ctx context.Context) (map[string]string, error) {
	rows, err := directory.db.QueryContext(ctx, `
		SELECT COALESCE(name, ''), COALESCE(phone, ''), COALESCE(kb_username, '')
		FROM roster
		WHERE COALESCE(name, '') <> ''
	`)
	if err != nil {
		return nil, fmt.Errorf("query roster: %w", err)
	}
	defer rows.Close()

	names := map[string]string{}
	for rows.Next() {
		var name, phone, username string
		if err := rows.Scan(&name, &phone, &username); err != nil {
			return nil, fmt.Errorf("scan roster: %w", err)
		}
		trimmedName := strings.TrimSpace(name)
		if trimmedName == "" {
			continue
		}
		if username := strings.TrimSpace(strings.ToLower(username)); username != "" {
			names[username] = trimmedName
		}
		if phone := normalizeRosterPhone(phone); phone != "" {
			names[phone] = trimmedName
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate roster: %w", err)
	}
	return names, nil
}

func normalizeRosterPhone(value string) string {
	phone := strings.TrimSpace(value)
	phone = strings.Map(func(runeValue rune) rune {
		switch runeValue {
		case ' ', '-', '(', ')':
			return -1
		default:
			return runeValue
		}
	}, phone)
	switch {
	case strings.HasPrefix(phone, "+86") && len(phone) == 14:
		return phone
	case strings.HasPrefix(phone, "86") && len(phone) == 13:
		return "+86" + phone[2:]
	case len(phone) == 11:
		return "+86" + phone
	default:
		return phone
	}
}
