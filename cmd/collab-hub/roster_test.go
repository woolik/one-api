package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

func TestSQLiteRosterDirectoryReturnsReadonlyContactNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manage.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE roster (
			name TEXT NOT NULL,
			phone TEXT NOT NULL DEFAULT '',
			kb_username TEXT NOT NULL DEFAULT ''
		);
		INSERT INTO roster(name, phone, kb_username) VALUES
			('李四', '13800000002', 'kb-aaaaaaaa'),
			('王五', '+86 138-0000-0003', ''),
			('', '13800000004', 'kb-cccccccc');
	`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	directory, err := NewSQLiteRosterDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	names, err := directory.ContactNames(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if names["kb-aaaaaaaa"] != "李四" || names["+8613800000002"] != "李四" {
		t.Fatalf("username/phone name missing: %+v", names)
	}
	if names["+8613800000003"] != "王五" {
		t.Fatalf("normalized phone name missing: %+v", names)
	}
	if _, err := os.Stat(path + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("read-only roster access created a WAL file: %v", err)
	}
}
