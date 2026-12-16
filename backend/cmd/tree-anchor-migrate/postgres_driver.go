//go:build postgres

package main

import _ "github.com/lib/pq"

func postgresDriverLinked() bool { return true }
