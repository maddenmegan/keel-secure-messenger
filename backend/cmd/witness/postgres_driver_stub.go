//go:build !postgres

package main

// The default development binary omits the PostgreSQL driver. Build with
// -tags postgres for the live SQL-backed service.
func postgresDriverLinked() bool { return false }
