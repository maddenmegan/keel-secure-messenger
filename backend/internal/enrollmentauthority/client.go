package enrollmentauthority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"example.org/keel/backend/internal/recoverywitness"
)

const maxRemoteAttestationBytes = 16 << 10

var (
	ErrRemoteConflict    = errors.New("Enrollment Authority rejected a conflicting enrollment")
	ErrRemoteUnavailable = errors.New("Enrollment Authority is unavailable")
)

// HTTPClient calls a separately operated Enrollment Authority. The supplied
// http.Client must use normal certificate verification and, for service-to-
// service deployments, an explicit mTLS client identity.
type HTTPClient struct {
	baseURL string
	client  *http.Client
}

func NewHTTPClient(baseURL string, client *http.Client) (*HTTPClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed == nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return nil, errors.New("Enrollment Authority URL must be an HTTPS origin without credentials, path, query or fragment")
	}
	if client == nil {
		return nil, errors.New("Enrollment Authority HTTP client is required")
	}
	copyClient := *client
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPClient{baseURL: "https://" + parsed.Host, client: &copyClient}, nil
}

func (c *HTTPClient) Ready(ctx context.Context) error {
	if c == nil || c.client == nil || ctx == nil {
		return ErrRemoteUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/readyz", nil)
	if err != nil {
		return ErrRemoteUnavailable
	}
	req.Header.Set("Accept", "application/json")
	response, err := c.client.Do(req)
	if err != nil {
		return ErrRemoteUnavailable
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<10+1))
	if err != nil || len(body) > 4<<10 || response.StatusCode != http.StatusOK || !isJSONContentType(response.Header.Get("Content-Type")) || rejectDuplicateJSONKeys(body) != nil {
		return ErrRemoteUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var result struct {
		Status string `json:"status"`
	}
	if err := decoder.Decode(&result); err != nil || result.Status != "ready" {
		return ErrRemoteUnavailable
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErrRemoteUnavailable
	}
	return nil
}

func (c *HTTPClient) Issue(ctx context.Context, request BootstrapRequest) (recoverywitness.BootstrapAttestation, error) {
	if c == nil || c.client == nil || ctx == nil {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	encoded, err := json.Marshal(request)
	if err != nil || len(encoded) > maxRemoteAttestationBytes {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/bootstrap", bytes.NewReader(encoded))
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(req)
	if err != nil {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxRemoteAttestationBytes+1))
	if err != nil || len(body) > maxRemoteAttestationBytes {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	if response.StatusCode == http.StatusConflict {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteConflict
	}
	if response.StatusCode != http.StatusCreated || !isJSONContentType(response.Header.Get("Content-Type")) || rejectDuplicateJSONKeys(body) != nil {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var attestation recoverywitness.BootstrapAttestation
	if err := decoder.Decode(&attestation); err != nil {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	if _, err := recoverywitness.BootstrapAttestationDigest(attestation); err != nil {
		return recoverywitness.BootstrapAttestation{}, ErrRemoteUnavailable
	}
	return attestation, nil
}

func isJSONContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && mediaType == "application/json"
}
