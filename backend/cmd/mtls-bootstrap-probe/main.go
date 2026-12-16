// Command mtls-bootstrap-probe drives a disposable first-device bootstrap
// against a running local KEEL API. It is an acceptance-test client, not an
// application client or a production command.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"example.org/keel/backend/internal/bootstrapprotocol"
)

const maxResponseBytes = 16 << 10

type bootstrapRequest struct {
	IdempotencyKey              string `json:"idempotency_key"`
	Username                    string `json:"username"`
	DeviceID                    string `json:"device_id"`
	SigningPublicKey            string `json:"signing_public_key"`
	IdentityPublicKey           string `json:"identity_public_key"`
	AccountRootSigningPublicKey string `json:"account_root_signing_public_key"`
	DeviceBindingSignature      string `json:"device_binding_signature"`
}

type bootstrapResponse struct {
	Status           string `json:"status"`
	AccountID        string `json:"account_id"`
	Username         string `json:"username"`
	DeviceID         string `json:"device_id"`
	BootstrapEventID string `json:"bootstrap_event_id"`
}

func main() {
	baseURL := flag.String("url", "http://127.0.0.1:18080", "local KEEL API origin (loopback HTTP only)")
	timeout := flag.Duration("timeout", 8*time.Second, "per-request timeout")
	flag.Parse()
	if flag.NArg() != 0 {
		fail("unexpected positional arguments")
	}
	if err := run(context.Background(), *baseURL, *timeout, http.DefaultClient); err != nil {
		fail(err.Error())
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "mtls-bootstrap-probe:", message)
	os.Exit(1)
}

func run(parent context.Context, rawURL string, timeout time.Duration, baseClient *http.Client) error {
	endpoint, err := validateLoopbackAPIURL(rawURL)
	if err != nil {
		return err
	}
	if timeout < time.Second || timeout > 30*time.Second {
		return errors.New("timeout must be between 1s and 30s")
	}
	if baseClient == nil {
		return errors.New("HTTP client is required")
	}

	payload, err := makeRequest()
	if err != nil {
		return fmt.Errorf("prepare signed bootstrap request: %w", err)
	}
	client := *baseClient
	client.Timeout = timeout
	// The probe must not follow a redirect and disclose the ephemeral test
	// identity or proof to another origin.
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	if client.Transport == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		client.Transport = transport
	}

	first, err := postBootstrap(parent, &client, endpoint, payload)
	if err != nil {
		return fmt.Errorf("first bootstrap request: %w", err)
	}
	if first.StatusCode != http.StatusCreated {
		return fmt.Errorf("first bootstrap returned HTTP %d; expected 201 Created", first.StatusCode)
	}
	if err := validateResponse(first.Body, "created", payload); err != nil {
		return fmt.Errorf("first bootstrap response: %w", err)
	}

	second, err := postBootstrap(parent, &client, endpoint, payload)
	if err != nil {
		return fmt.Errorf("exact-retry bootstrap request: %w", err)
	}
	if second.StatusCode != http.StatusOK {
		return fmt.Errorf("exact retry returned HTTP %d; expected 200 OK", second.StatusCode)
	}
	if err := validateRetry(first.Body, second.Body); err != nil {
		return fmt.Errorf("exact-retry response: %w", err)
	}

	fmt.Printf("BOOTSTRAP_CREATED username=%s account_id=%s device_id=%s event_id=%s\n",
		first.Body.Username, first.Body.AccountID, first.Body.DeviceID, first.Body.BootstrapEventID)
	fmt.Println("BOOTSTRAP_EXACT_RETRY=PASS (HTTP 200, same account and event identifiers)")
	return nil
}

func validateLoopbackAPIURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", errors.New("API URL is invalid")
	}
	if u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("API URL must be a plain loopback HTTP origin without credentials, path, query or fragment")
	}
	host := strings.Trim(u.Hostname(), "[]")
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", errors.New("API URL host must be localhost or a loopback IP address")
	}
	if u.Port() == "" {
		return "", errors.New("API URL must include an explicit port")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func makeRequest() (bootstrapRequest, error) {
	identity, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return bootstrapRequest{}, err
	}
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return bootstrapRequest{}, err
	}
	rootPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return bootstrapRequest{}, err
	}
	identityDER, err := x509.MarshalPKIXPublicKey(&identity.PublicKey)
	if err != nil {
		return bootstrapRequest{}, err
	}
	signingDER, err := x509.MarshalPKIXPublicKey(&signing.PublicKey)
	if err != nil {
		return bootstrapRequest{}, err
	}

	var randomID [10]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return bootstrapRequest{}, err
	}
	var idempotency [32]byte
	if _, err := rand.Read(idempotency[:]); err != nil {
		return bootstrapRequest{}, err
	}
	username := "mtlsprobe_" + hex.EncodeToString(randomID[:])
	deviceID := "device_" + hex.EncodeToString(randomID[:])
	message := bootstrapprotocol.DeviceBindingPayloadV2(username, deviceID, signingDER, rootPublic)
	digest := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, identity, digest[:])
	if err != nil {
		return bootstrapRequest{}, err
	}
	return bootstrapRequest{
		IdempotencyKey:              base64.RawURLEncoding.EncodeToString(idempotency[:]),
		Username:                    username,
		DeviceID:                    deviceID,
		SigningPublicKey:            base64.RawURLEncoding.EncodeToString(signingDER),
		IdentityPublicKey:           base64.RawURLEncoding.EncodeToString(identityDER),
		AccountRootSigningPublicKey: base64.RawURLEncoding.EncodeToString(rootPublic),
		DeviceBindingSignature:      base64.RawURLEncoding.EncodeToString(signature),
	}, nil
}

func postBootstrap(parent context.Context, client *http.Client, baseURL string, payload bootstrapRequest) (httpResult, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return httpResult{}, err
	}
	ctx, cancel := context.WithTimeout(parent, client.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v2/accounts/bootstrap", bytes.NewReader(body))
	if err != nil {
		return httpResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return httpResult{}, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return httpResult{}, err
	}
	if len(data) > maxResponseBytes {
		return httpResult{}, errors.New("API response exceeded 16 KiB")
	}
	var decoded bootstrapResponse
	if response.StatusCode == http.StatusCreated || response.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, &decoded); err != nil {
			return httpResult{}, errors.New("API returned malformed JSON")
		}
	}
	return httpResult{StatusCode: response.StatusCode, Body: decoded}, nil
}

type httpResult struct {
	StatusCode int
	Body       bootstrapResponse
}

func validateResponse(got bootstrapResponse, expectedStatus string, request bootstrapRequest) error {
	if got.Status != expectedStatus || got.Username != request.Username || got.DeviceID != request.DeviceID ||
		got.AccountID == "" || got.BootstrapEventID == "" {
		return errors.New("response does not bind the expected account, device and bootstrap event")
	}
	return nil
}

func validateRetry(first, second bootstrapResponse) error {
	if second.Status != "already_created" || first.AccountID == "" || first.BootstrapEventID == "" ||
		second.AccountID != first.AccountID || second.Username != first.Username ||
		second.DeviceID != first.DeviceID || second.BootstrapEventID != first.BootstrapEventID {
		return errors.New("exact retry changed account or bootstrap event identity")
	}
	return nil
}
