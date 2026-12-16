package database

import (
	"net/url"
	"testing"
)

func TestValidatePostgresURL(t *testing.T) {
	tests := []struct {
		name, raw, environment string
		wantErr                bool
	}{
		{"production verified TLS", "postgres://keel:secret@db.example.com:5432/keel?sslmode=verify-full", "production", false},
		{"development loopback plaintext", "postgres://keel:secret@127.0.0.1:5432/keel_test?sslmode=disable", "development", false},
		{"development localhost plaintext", "postgres://keel:secret@localhost:5432/keel_test?sslmode=disable", "development", false},
		{"production refuses plaintext", "postgres://keel:secret@db.example.com:5432/keel?sslmode=disable", "production", true},
		{"development refuses remote plaintext", "postgres://keel:secret@db.example.com:5432/keel?sslmode=disable", "development", true},
		{"refuses require without verification", "postgres://keel:secret@db.example.com:5432/keel?sslmode=require", "production", true},
		{"requires explicit TLS mode", "postgres://keel:secret@db.example.com:5432/keel", "production", true},
		{"rejects duplicate TLS modes", "postgres://keel:secret@db.example.com:5432/keel?sslmode=verify-full&sslmode=disable", "development", true},
		{"requires database name", "postgres://keel:secret@db.example.com:5432/?sslmode=verify-full", "production", true},
		{"requires user", "postgres://db.example.com:5432/keel?sslmode=verify-full", "production", true},
		{"rejects wrong scheme", "mysql://keel:secret@db.example.com:3306/keel?sslmode=verify-full", "production", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := ValidatePostgresURL(test.raw, test.environment)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidatePostgresURL() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}

func TestValidatePostgresURLAddsBoundedDriverDefaults(t *testing.T) {
	got, err := ValidatePostgresURL("postgres://keel:secret@127.0.0.1:5432/keel_test?sslmode=disable", "development")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	if query.Get("connect_timeout") != "5" {
		t.Fatalf("connect_timeout = %q, want default 5 seconds", query.Get("connect_timeout"))
	}
	if query.Get("application_name") != "keel-api" {
		t.Fatalf("application_name = %q, want keel-api", query.Get("application_name"))
	}
}

func TestValidatePostgresURLValidatesExplicitConnectionTimeout(t *testing.T) {
	for _, test := range []struct {
		name, timeout string
		wantErr       bool
	}{
		{name: "one second", timeout: "1"},
		{name: "thirty seconds", timeout: "30"},
		{name: "zero", timeout: "0", wantErr: true},
		{name: "too large", timeout: "31", wantErr: true},
		{name: "not numeric", timeout: "soon", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := "postgres://keel:secret@127.0.0.1:5432/keel_test?sslmode=disable&connect_timeout=" + test.timeout
			_, err := ValidatePostgresURL(raw, "development")
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidatePostgresURL() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
	_, err := ValidatePostgresURL("postgres://keel:secret@127.0.0.1:5432/keel_test?sslmode=disable&connect_timeout=5&connect_timeout=10", "development")
	if err == nil {
		t.Fatal("expected duplicate connect_timeout to be rejected")
	}
}

func TestValidatePostgresURLDoesNotEchoSecrets(t *testing.T) {
	_, err := ValidatePostgresURL("postgres://sensitive-user:very-secret@db.example.com/keel?sslmode=require", "production")
	if err == nil {
		t.Fatal("expected validation error")
	}
	if contains(err.Error(), "very-secret") || contains(err.Error(), "sensitive-user") {
		t.Fatalf("error leaked credentials: %v", err)
	}
}

func TestParsePoolSettings(t *testing.T) {
	got, err := ParsePoolSettings("32", "8")
	if err != nil {
		t.Fatal(err)
	}
	if got.MaxOpen != 32 || got.MaxIdle != 8 {
		t.Fatalf("unexpected pool settings: %+v", got)
	}
	defaults, err := ParsePoolSettings("", "")
	if err != nil || defaults != (PoolSettings{MaxOpen: 20, MaxIdle: 5}) {
		t.Fatalf("unexpected defaults: %+v err=%v", defaults, err)
	}
	for _, values := range [][2]string{{"0", "0"}, {"257", "1"}, {"10", "11"}, {"abc", "1"}, {"10", "-1"}} {
		if _, err := ParsePoolSettings(values[0], values[1]); err == nil {
			t.Errorf("expected invalid pool settings for %q/%q", values[0], values[1])
		}
	}
}

func contains(value, fragment string) bool {
	for i := 0; i+len(fragment) <= len(value); i++ {
		if value[i:i+len(fragment)] == fragment {
			return true
		}
	}
	return false
}
