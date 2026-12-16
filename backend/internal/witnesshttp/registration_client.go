package witnesshttp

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

const maxRegistrationResponseBytes = 4 << 10

var (
	ErrRegistrationConflict    = errors.New("Witness rejected a conflicting root registration")
	ErrRegistrationUntrusted   = errors.New("Witness rejected the bootstrap attestation")
	ErrRegistrationUnavailable = errors.New("Witness registration service is unavailable")
)

type RegistrationClient struct {
	baseURL string
	client  *http.Client
}

// NewRegistrationClient requires an HTTPS origin. The supplied HTTP client
// must verify the server certificate and should present a service-specific
// mTLS certificate when the Witness listener requires one.
func NewRegistrationClient(baseURL string, client *http.Client) (*RegistrationClient, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed == nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return nil, errors.New("Witness URL must be an HTTPS origin without credentials, path, query or fragment")
	}
	if client == nil {
		return nil, errors.New("Witness HTTP client is required")
	}
	copyClient := *client
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &RegistrationClient{baseURL: "https://" + parsed.Host, client: &copyClient}, nil
}

func (c *RegistrationClient) Ready(ctx context.Context) error {
	if c == nil || c.client == nil || ctx == nil {
		return ErrRegistrationUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/readyz", nil)
	if err != nil {
		return ErrRegistrationUnavailable
	}
	req.Header.Set("Accept", "application/json")
	response, err := c.client.Do(req)
	if err != nil {
		return ErrRegistrationUnavailable
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<10+1))
	if err != nil || len(body) > 4<<10 || response.StatusCode != http.StatusOK {
		return ErrRegistrationUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || rejectRegistrationResponseDuplicateJSONKeys(body) != nil {
		return ErrRegistrationUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var result struct {
		Status string `json:"status"`
	}
	if err := decoder.Decode(&result); err != nil || result.Status != "ready" {
		return ErrRegistrationUnavailable
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErrRegistrationUnavailable
	}
	return nil
}

func (c *RegistrationClient) Register(ctx context.Context, attestation recoverywitness.BootstrapAttestation) error {
	if c == nil || c.client == nil || ctx == nil {
		return ErrRegistrationUnavailable
	}
	if _, err := recoverywitness.BootstrapAttestationDigest(attestation); err != nil {
		return ErrRegistrationUntrusted
	}
	encoded, err := json.Marshal(struct {
		Attestation recoverywitness.BootstrapAttestation `json:"attestation"`
	}{Attestation: attestation})
	if err != nil || len(encoded) > maxRegistrationResponseBytes*4 {
		return ErrRegistrationUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/registrations", bytes.NewReader(encoded))
	if err != nil {
		return ErrRegistrationUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(req)
	if err != nil {
		return ErrRegistrationUnavailable
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxRegistrationResponseBytes+1))
	if err != nil || len(body) > maxRegistrationResponseBytes {
		return ErrRegistrationUnavailable
	}
	switch response.StatusCode {
	case http.StatusUnauthorized:
		return ErrRegistrationUntrusted
	case http.StatusConflict:
		return ErrRegistrationConflict
	case http.StatusCreated:
		// Continue with strict response validation below.
	default:
		return ErrRegistrationUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return ErrRegistrationUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var result struct {
		Status           string `json:"status"`
		AccountID        string `json:"account_id"`
		BootstrapEventID string `json:"bootstrap_event_id"`
	}
	if rejectRegistrationResponseDuplicateJSONKeys(body) != nil {
		return ErrRegistrationUnavailable
	}
	if err := decoder.Decode(&result); err != nil {
		return ErrRegistrationUnavailable
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErrRegistrationUnavailable
	}
	if result.Status != "registered" || result.AccountID != attestation.AccountID || result.BootstrapEventID != attestation.BootstrapEventID {
		return ErrRegistrationUnavailable
	}
	return nil
}

// rejectRegistrationResponseDuplicateJSONKeys rejects ambiguous duplicate
// response fields, including escaped-equivalent names and nested duplicates.
func rejectRegistrationResponseDuplicateJSONKeys(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := scanRegistrationJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func scanRegistrationJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("invalid JSON object key")
			}
			if _, exists := seen[key]; exists {
				return errors.New("duplicate JSON object key")
			}
			seen[key] = struct{}{}
			if err := scanRegistrationJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for decoder.More() {
			if err := scanRegistrationJSONValue(decoder); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}
