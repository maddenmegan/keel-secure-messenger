package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"example.org/keel/backend/internal/accountanchor"
	"example.org/keel/backend/internal/database"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
func run() error {
	if !postgresDriverLinked() {
		return errors.New("PostgreSQL driver is not linked; rebuild with -tags postgres")
	}
	environment := strings.ToLower(strings.TrimSpace(os.Getenv("KEEL_ENV")))
	if environment == "" {
		environment = "development"
	}
	if environment != "development" && environment != "production" {
		return errors.New("KEEL_ENV must be development or production")
	}
	rawURL := strings.TrimSpace(os.Getenv("KEEL_ACCOUNT_ANCHOR_MIGRATION_DATABASE_URL"))
	if rawURL == "" {
		return errors.New("KEEL_ACCOUNT_ANCHOR_MIGRATION_DATABASE_URL is required; use a dedicated schema-owner role for the Account Anchor database")
	}
	dsn, err := database.ValidatePostgresURL(rawURL, environment)
	if err != nil {
		return fmt.Errorf("validate account anchor migration database URL: %w", err)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("open account anchor migration database")
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return errors.New("account anchor migration database is unavailable")
	}
	if err := accountanchor.MigrateSQLStore(ctx, db); err != nil {
		return fmt.Errorf("apply account anchor schema migration: %w", err)
	}
	if err := accountanchor.VerifySQLStoreSchema(ctx, db); err != nil {
		return fmt.Errorf("verify account anchor migration: %w", err)
	}
	log.Print("Account Anchor schema migration verified. Use a separate runtime role: state SELECT/INSERT/UPDATE; history SELECT/INSERT only; migration ledger SELECT only. Do not grant table ownership, schema CREATE or superuser.")
	return nil
}
