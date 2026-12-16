// Package database validates the database settings accepted by the KEEL API.
// The application deliberately accepts PostgreSQL URLs only, so TLS policy
// can be checked before a driver is asked to dial the database.
package database

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ValidatePostgresURL validates a PostgreSQL URL without exposing credentials
// in returned errors. Production requires full TLS server identity checking.
// Plaintext connections are accepted only for loopback development databases.
func ValidatePostgresURL(raw, environment string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("database URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("database URL is invalid")
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return "", errors.New("database URL scheme must be postgres or postgresql")
	}
	if parsed.Hostname() == "" || parsed.Path == "" || parsed.Path == "/" {
		return "", errors.New("database URL must include a host and database name")
	}
	if parsed.User == nil || strings.TrimSpace(parsed.User.Username()) == "" {
		return "", errors.New("database URL must include a database user")
	}
	if parsed.Fragment != "" {
		return "", errors.New("database URL must not contain a fragment")
	}

	query := parsed.Query()
	sslModes := query["sslmode"]
	if len(sslModes) != 1 {
		return "", errors.New("database URL must specify exactly one sslmode parameter")
	}
	sslMode := strings.ToLower(strings.TrimSpace(sslModes[0]))
	switch sslMode {
	case "verify-full":
	case "disable":
		if !strings.EqualFold(strings.TrimSpace(environment), "development") {
			return "", errors.New("sslmode=disable is allowed only in KEEL_ENV=development")
		}
		host := parsed.Hostname()
		ip := net.ParseIP(host)
		if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(host, "localhost") {
			return "", errors.New("sslmode=disable is allowed only for a loopback database host")
		}
	default:
		return "", fmt.Errorf("database sslmode must be verify-full (or disable for loopback development); received %q", sslMode)
	}

	// database/sql may create new connections asynchronously, outside the
	// context passed to PingContext or QueryContext. Keep the driver's own
	// connection attempt bounded as well. lib/pq accepts PostgreSQL runtime
	// parameters in URL query strings.
	if values, exists := query["connect_timeout"]; exists {
		if len(values) != 1 {
			return "", errors.New("database URL must specify at most one connect_timeout parameter")
		}
		seconds, err := strconv.Atoi(strings.TrimSpace(values[0]))
		if err != nil || seconds < 1 || seconds > 30 {
			return "", errors.New("database connect_timeout must be an integer between 1 and 30 seconds")
		}
	} else {
		query.Set("connect_timeout", "5")
	}
	if values, exists := query["application_name"]; exists {
		if len(values) != 1 || strings.TrimSpace(values[0]) == "" || len(values[0]) > 63 {
			return "", errors.New("database application_name must be a single non-empty value of at most 63 bytes")
		}
	} else {
		query.Set("application_name", "keel-api")
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

// PoolSettings controls the database/sql connection pool. Values are validated
// before use so a typo cannot silently create an unbounded or unusable pool.
type PoolSettings struct {
	MaxOpen int
	MaxIdle int
}

func ParsePoolSettings(maxOpenRaw, maxIdleRaw string) (PoolSettings, error) {
	maxOpen := 20
	maxIdle := 5
	if strings.TrimSpace(maxOpenRaw) != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(maxOpenRaw))
		if err != nil {
			return PoolSettings{}, errors.New("KEEL_DB_MAX_OPEN_CONNS must be an integer")
		}
		maxOpen = parsed
	}
	if strings.TrimSpace(maxIdleRaw) != "" {
		parsed, err := strconv.Atoi(strings.TrimSpace(maxIdleRaw))
		if err != nil {
			return PoolSettings{}, errors.New("KEEL_DB_MAX_IDLE_CONNS must be an integer")
		}
		maxIdle = parsed
	}
	if maxOpen < 1 || maxOpen > 256 {
		return PoolSettings{}, errors.New("KEEL_DB_MAX_OPEN_CONNS must be between 1 and 256")
	}
	if maxIdle < 0 || maxIdle > maxOpen {
		return PoolSettings{}, errors.New("KEEL_DB_MAX_IDLE_CONNS must be between 0 and KEEL_DB_MAX_OPEN_CONNS")
	}
	return PoolSettings{MaxOpen: maxOpen, MaxIdle: maxIdle}, nil
}
