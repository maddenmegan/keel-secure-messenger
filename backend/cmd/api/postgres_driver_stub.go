//go:build !postgres

package main

// The default local-development binary deliberately omits network database
// drivers. Build with -tags postgres to include the reviewed PostgreSQL driver.
func postgresDriverLinked() bool { return false }
