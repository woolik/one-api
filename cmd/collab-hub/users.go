package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

const userStatusEnabled = 1

var errUserDisabled = errors.New("user disabled")

type HubUser struct {
	ID          int    `json:"userId"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Phone       string `json:"phone"`
	Status      int    `json:"-"`
}

type UserDirectory interface {
	UserByAccessToken(ctx context.Context, token string) (HubUser, error)
	UserByID(ctx context.Context, userID int) (HubUser, error)
	EnabledUsers(ctx context.Context) ([]HubUser, error)
}

type SQLUserDirectory struct {
	db *sql.DB
}

func NewSQLUserDirectory(dsn string) (*SQLUserDirectory, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open one-api database: %w", err)
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect one-api database: %w", err)
	}
	return &SQLUserDirectory{db: db}, nil
}

func (directory *SQLUserDirectory) Close() error {
	if directory == nil || directory.db == nil {
		return nil
	}
	return directory.db.Close()
}

func (directory *SQLUserDirectory) UserByAccessToken(ctx context.Context, token string) (HubUser, error) {
	if token == "" {
		return HubUser{}, errors.New("empty access token")
	}
	var user HubUser
	err := directory.db.QueryRowContext(ctx, `
			SELECT id, username, display_name, phone, status
		FROM users
		WHERE access_token = ?
		`, token).Scan(&user.ID, &user.Username, &user.DisplayName, &user.Phone, &user.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return HubUser{}, errors.New("invalid access token")
	}
	if err != nil {
		return HubUser{}, fmt.Errorf("query one-api user: %w", err)
	}
	if user.Status != userStatusEnabled {
		return HubUser{}, errUserDisabled
	}
	return user, nil
}

func (directory *SQLUserDirectory) UserByID(ctx context.Context, userID int) (HubUser, error) {
	if userID <= 0 {
		return HubUser{}, errors.New("invalid user id")
	}
	var user HubUser
	err := directory.db.QueryRowContext(ctx, `
			SELECT id, username, display_name, phone, status
		FROM users
		WHERE id = ?
		`, userID).Scan(&user.ID, &user.Username, &user.DisplayName, &user.Phone, &user.Status)
	if errors.Is(err, sql.ErrNoRows) {
		return HubUser{}, errors.New("user not found")
	}
	if err != nil {
		return HubUser{}, fmt.Errorf("query one-api user: %w", err)
	}
	return user, nil
}

func (directory *SQLUserDirectory) EnabledUsers(ctx context.Context) ([]HubUser, error) {
	rows, err := directory.db.QueryContext(ctx, `
		SELECT id, username, display_name, phone, status
		FROM users
		WHERE status = ?
		ORDER BY id
	`, userStatusEnabled)
	if err != nil {
		return nil, fmt.Errorf("query one-api users: %w", err)
	}
	defer rows.Close()

	users := make([]HubUser, 0)
	for rows.Next() {
		var user HubUser
		if err := rows.Scan(&user.ID, &user.Username, &user.DisplayName, &user.Phone, &user.Status); err != nil {
			return nil, fmt.Errorf("scan one-api user: %w", err)
		}
		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate one-api users: %w", err)
	}
	return users, nil
}
