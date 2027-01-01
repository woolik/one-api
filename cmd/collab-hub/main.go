package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	once := flag.Bool("once", false, "run one readiness check and exit")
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
		return fmt.Errorf("DATABAG_URL must be an absolute URL")
	}
	if parsedURL.Scheme != "https" && !isLoopbackHost(parsedURL.Hostname()) {
		return fmt.Errorf("DATABAG_URL must use HTTPS outside localhost")
	}

	httpClient, err := databagHTTPClient(parsedURL.Scheme == "https")
	if err != nil {
		return err
	}
	databag, err := NewDatabagClient(parsedURL, adminToken, httpClient)
	if err != nil {
		return err
	}
	users, err := NewSQLUserDirectory(sqlDSN)
	if err != nil {
		return err
	}
	defer users.Close()

	rosterPath := os.Getenv("COLLAB_ROSTER_DB_PATH")
	var roster RosterDirectory = noopRosterDirectory{}
	if rosterPath != "" {
		sqliteRoster, err := NewSQLiteRosterDirectory(rosterPath)
		if err != nil {
			return err
		}
		defer sqliteRoster.Close()
		roster = sqliteRoster
	}

	statePath := os.Getenv("COLLAB_HUB_STATE_PATH")
	if statePath == "" {
		statePath = "/var/lib/collab-hub/state.json"
	}
	mappingPath := os.Getenv("COLLAB_SYNC_STATE_PATH")
	if mappingPath == "" {
		mappingPath = "/var/lib/collab-sync/state.json"
	}
	state, err := OpenConversationStore(statePath)
	if err != nil {
		return err
	}

	addr := os.Getenv("COLLAB_HUB_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18080"
	}
	server := NewServer(Config{
		Databag:     databag,
		Users:       users,
		Roster:      roster,
		State:       state,
		MappingPath: mappingPath,
	})
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	listenerErr := make(chan error, 1)
	go func() { listenerErr <- httpServer.ListenAndServe() }()
	log.Printf("collab-hub listening on %s", addr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-listenerErr:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}

func databagHTTPClient(secure bool) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if secure {
		caFile := os.Getenv("DATABAG_CA_CERT_FILE")
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("load system certificate pool: %w", err)
		}
		if caFile != "" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				return nil, fmt.Errorf("read DATABAG_CA_CERT_FILE: %w", err)
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("DATABAG_CA_CERT_FILE contains no valid certificate")
			}
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Timeout: 120 * time.Second, Transport: transport}, nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
