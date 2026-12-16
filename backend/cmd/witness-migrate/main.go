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
	"example.org/keel/backend/internal/recoverywitness"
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
	rawURL := strings.TrimSpace(os.Getenv("KEEL_WITNESS_MIGRATION_DATABASE_URL"))
	if rawURL == "" {
		return errors.New("KEEL_WITNESS_MIGRATION_DATABASE_URL is required; use a dedicated schema-owner role for the Witness database")
	}
	dsn, err := database.ValidatePostgresURL(rawURL, environment)
	if err != nil {
		return fmt.Errorf("validate Witness migration database URL: %w", err)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("open Witness migration database")
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return errors.New("Witness migration database is unavailable")
	}
	if err := recoverywitness.MigrateSQLWitness(ctx, db); err != nil {
		return fmt.Errorf("apply Witness schema migrations: %w", err)
	}
	if err := recoverywitness.VerifySQLWitnessSchema(ctx, db); err != nil {
		return fmt.Errorf("verify Witness schema migrations: %w", err)
	}
	log.Print("Witness schema v1-v4 migration chain verified. Create a separate non-owner runtime role; grant only the documented table/column privileges. Never run the Witness service with the migration-owner role.")
	return nil
}
