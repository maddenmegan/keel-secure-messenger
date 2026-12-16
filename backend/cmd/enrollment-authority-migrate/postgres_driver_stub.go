//go:build !postgres

package main

func postgresDriverLinked() bool { return false }
