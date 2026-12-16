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

	"example.org/keel/backend/internal/database"
	"example.org/keel/backend/internal/enrollmentauthority"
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
	rawURL := strings.TrimSpace(os.Getenv("KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL"))
	if rawURL == "" {
		return errors.New("KEEL_ENROLLMENT_AUTHORITY_MIGRATION_DATABASE_URL is required; use a dedicated schema-owner role for the independent Enrollment Authority database")
	}
	dsn, err := database.ValidatePostgresURL(rawURL, environment)
	if err != nil {
		return fmt.Errorf("validate Enrollment Authority migration database URL: %w", err)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("open Enrollment Authority migration database")
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return errors.New("Enrollment Authority migration database is unavailable")
	}
	if err := enrollmentauthority.MigrateSQLStore(ctx, db); err != nil {
		return fmt.Errorf("apply Enrollment Authority schema migration: %w", err)
	}
	if err := enrollmentauthority.VerifySQLStoreSchema(ctx, db); err != nil {
		return fmt.Errorf("verify Enrollment Authority schema migration: %w", err)
	}
	log.Print("Enrollment Authority schema migration verified. Configure a separate runtime role with SELECT, column-scoped INSERT for idempotency_key_hash/request_digest/username/account_id/bootstrap_event_id, and column-scoped UPDATE for attestation_json/issued_at only. Do not grant ownership, schema CREATE, DELETE, TRUNCATE or superuser.")
	return nil
}
