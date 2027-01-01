package main

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

type OneAPIUser struct {
	ID       int
	Username string
	Status   int
}

type UserSource interface {
	Users(ctx context.Context) ([]OneAPIUser, error)
}

type SQLUserSource struct {
	db *sql.DB
}

func NewSQLUserSource(dsn string) (*SQLUserSource, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("open one-api database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect one-api database: %w", err)
	}
	return &SQLUserSource{db: db}, nil
}

func (source *SQLUserSource) Users(ctx context.Context) ([]OneAPIUser, error) {
	rows, err := source.db.QueryContext(ctx, `
		SELECT id, username, status
		FROM users
		ORDER BY id
	`)
	if err != nil {
		return nil, fmt.Errorf("query one-api users: %w", err)
	}
	defer rows.Close()

	var users []OneAPIUser
	for rows.Next() {
		var user OneAPIUser
		if err := rows.Scan(&user.ID, &user.Username, &user.Status); err != nil {
			return nil, fmt.Errorf("scan one-api user: %w", err)
		}
		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate one-api users: %w", err)
	}
	return users, nil
}

func (source *SQLUserSource) Close() error {
	if source == nil || source.db == nil {
		return nil
	}
	return source.db.Close()
}
