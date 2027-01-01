package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	once := flag.Bool("once", false, "run one synchronization cycle and exit")
	flag.Parse()

	if err := run(*once); err != nil {
		log.Fatal(err)
	}
}

func run(once bool) error {
	databagURL := os.Getenv("DATABAG_URL")
	adminToken := os.Getenv("DATABAG_ADMIN_TOKEN")
	sqlDSN := os.Getenv("SQL_DSN")
	if databagURL == "" || adminToken == "" || sqlDSN == "" {
		return fmt.Errorf("DATABAG_URL, DATABAG_ADMIN_TOKEN, and SQL_DSN must be set")
	}

	parsedURL, err := url.Parse(databagURL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return fmt.Errorf("DATABAG_URL must be an absolute HTTP URL")
	}
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return fmt.Errorf("DATABAG_URL must use HTTP or HTTPS")
	}

	interval, err := durationEnv("COLLAB_SYNC_INTERVAL", time.Minute)
	if err != nil {
		return err
	}
	if interval <= 0 {
		return fmt.Errorf("COLLAB_SYNC_INTERVAL must be positive")
	}

	statePath := os.Getenv("COLLAB_SYNC_STATE_PATH")
	if statePath == "" {
		statePath = "/var/lib/collab-sync/state.json"
	}

	users, err := NewSQLUserSource(sqlDSN)
	if err != nil {
		return err
	}
	defer users.Close()

	client, err := NewDatabagClient(parsedURL, adminToken)
	if err != nil {
		return err
	}
	store := NewStateStore(statePath)
	state, err := store.Load()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		if err := synchronize(ctx, users, client, store, state); err != nil {
			if once {
				return err
			}
			log.Printf("sync failed: %v", err)
		}
		if once {
			return nil
		}

		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func durationEnv(name string, fallback time.Duration) (time.Duration, error) {
	value := os.Getenv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", name, err)
	}
	return parsed, nil
}
