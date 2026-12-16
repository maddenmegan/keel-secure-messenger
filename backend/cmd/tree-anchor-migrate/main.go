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
	"example.org/keel/backend/internal/treeanchor"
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
	databaseURL := strings.TrimSpace(os.Getenv("KEEL_ANCHOR_MIGRATION_DATABASE_URL"))
	if databaseURL == "" {
		return errors.New("KEEL_ANCHOR_MIGRATION_DATABASE_URL is required; use a dedicated schema-owner role for the anchor database")
	}
	dsn, err := database.ValidatePostgresURL(databaseURL, environment)
	if err != nil {
		return fmt.Errorf("validate anchor migration database URL: %w", err)
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return errors.New("open anchor migration database")
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return errors.New("anchor migration database is unavailable")
	}
	if err := treeanchor.MigrateSQLStore(ctx, db); err != nil {
		return fmt.Errorf("apply anchor schema migration: %w", err)
	}
	if err := treeanchor.VerifySQLStoreSchema(ctx, db); err != nil {
		return fmt.Errorf("verify anchor schema migration: %w", err)
	}
	log.Print("Global Anchor schema migration verified. Grant SELECT/INSERT on state and column-scoped UPDATE only on mutable head/receipt fields; grant SELECT/INSERT on history and SELECT on migration metadata. Do not grant table-wide UPDATE or any history UPDATE/DELETE/TRUNCATE privilege.")
	return nil
}
