package httpapi

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"example.org/keel/backend/internal/enrollmentauthority"
	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/store"
	"example.org/keel/backend/internal/witnesshttp"
)

const maxAuthorityBootstrapBody = 12 << 10

type authorityBootstrapRequest struct {
	IdempotencyKey              string `json:"idempotency_key"`
	Username                    string `json:"username"`
	DeviceID                    string `json:"device_id"`
	SigningPublicKey            string `json:"signing_public_key"`
	IdentityPublicKey           string `json:"identity_public_key"`
	AccountRootSigningPublicKey string `json:"account_root_signing_public_key"`
	DeviceBindingSignature      string `json:"device_binding_signature"`
}

// bootstrapAccountWithAuthority performs the first-device registration as a
// recoverable cross-service workflow. The independent Enrollment Authority
// allocates and signs identity; the independent Witness must accept and anchor
// that attestation before the primary API creates its local account row.
func (a *API) bootstrapAccountWithAuthority(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "authority-bootstrap", 3, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	if a.bootstrapAuthority == nil || a.bootstrapWitness == nil {
		writeError(w, http.StatusServiceUnavailable, "authority_bootstrap_unavailable")
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "query_not_allowed")
		return
	}
	var request authorityBootstrapRequest
	if !decodeAuthorityBootstrapJSON(w, r, &request) {
		return
	}
	prepared, authorityRequest, err := prepareAuthorityBootstrap(request)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_bootstrap_request")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	attestation, err := a.bootstrapAuthority.Issue(ctx, authorityRequest)
	if err != nil {
		if errors.Is(err, enrollmentauthority.ErrRemoteConflict) {
			writeError(w, http.StatusConflict, "enrollment_conflict")
		} else {
			writeError(w, http.StatusServiceUnavailable, "enrollment_authority_unavailable")
		}
		return
	}
	if err := validateAuthorityAttestation(attestation, prepared); err != nil {
		writeError(w, http.StatusBadGateway, "enrollment_authority_response_invalid")
		return
	}
	if _, err := recoverywitness.BootstrapAttestationDigest(attestation); err != nil {
		writeError(w, http.StatusBadGateway, "enrollment_authority_response_invalid")
		return
	}
	// Registration is deliberately before the local account INSERT. An exact
	// retry is idempotent at both the Authority and Witness, so a lost response
	// or uncertain local transaction can be retried without changing identity.
	if err := a.bootstrapWitness.Register(ctx, attestation); err != nil {
		switch {
		case errors.Is(err, witnesshttp.ErrRegistrationConflict):
			writeError(w, http.StatusConflict, "witness_registration_conflict")
		case errors.Is(err, witnesshttp.ErrRegistrationUntrusted):
			writeError(w, http.StatusBadGateway, "witness_rejected_attestation")
		default:
			writeError(w, http.StatusServiceUnavailable, "witness_registration_unavailable")
		}
		return
	}

	createdAt := time.Unix(attestation.IssuedAtUnix, 0).UTC()
	account := store.Account{
		ID: attestation.AccountID, Username: attestation.Username,
		IdentityPublicKey:    append([]byte(nil), prepared.identityKey...),
		RootSigningPublicKey: append([]byte(nil), prepared.rootKey...), CreatedAt: createdAt,
	}
	device := store.Device{
		ID: attestation.DeviceID, AccountID: attestation.AccountID,
		SigningKey: append([]byte(nil), prepared.signingKey...), CreatedAt: createdAt,
	}
	createErr := a.store.CreateAccount(ctx, account, device)
	if createErr != nil {
		// SQL commit outcomes can be uncertain when a connection drops. Treat an
		// existing row as success only when every identity-bearing field matches.
		if !a.authorityBootstrapAlreadyStored(ctx, attestation, prepared) {
			if errors.Is(createErr, store.ErrConflict) {
				writeError(w, http.StatusConflict, "account_conflict")
			} else {
				writeError(w, http.StatusServiceUnavailable, "account_store_unavailable")
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "already_created", "account_id": attestation.AccountID,
			"username": attestation.Username, "device_id": attestation.DeviceID,
			"bootstrap_event_id": attestation.BootstrapEventID,
		})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"status": "created", "account_id": attestation.AccountID,
		"username": attestation.Username, "device_id": attestation.DeviceID,
		"bootstrap_event_id": attestation.BootstrapEventID,
	})
}

type preparedAuthorityBootstrap struct {
	username       string
	deviceID       string
	identityKey    []byte
	signingKey     []byte
	rootKey        []byte
	deviceSig      []byte
	transcriptHash []byte
}

func prepareAuthorityBootstrap(request authorityBootstrapRequest) (preparedAuthorityBootstrap, enrollmentauthority.BootstrapRequest, error) {
	if request.Username != strings.ToLower(strings.TrimSpace(request.Username)) || !usernamePattern.MatchString(request.Username) || !opaqueIDPattern.MatchString(request.DeviceID) {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, errors.New("invalid account or device identifier")
	}
	idempotencyKey, err := base64.RawURLEncoding.DecodeString(request.IdempotencyKey)
	if err != nil || len(idempotencyKey) < 16 || len(idempotencyKey) > 64 || base64.RawURLEncoding.EncodeToString(idempotencyKey) != request.IdempotencyKey {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, errors.New("idempotency key must be canonical base64url with at least 128 bits of entropy")
	}
	identityKey, err := decodeAuthorityBase64(request.IdentityPublicKey, 1, 512)
	if err != nil {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, err
	}
	signingKey, err := decodeAuthorityBase64(request.SigningPublicKey, 1, 512)
	if err != nil {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, err
	}
	rootKey, err := decodeAuthorityBase64(request.AccountRootSigningPublicKey, 32, 32)
	if err != nil {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, err
	}
	deviceSignature, err := decodeAuthorityBase64(request.DeviceBindingSignature, 8, 80)
	if err != nil {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, err
	}
	if _, err := parseDevicePublicKey(identityKey); err != nil {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, err
	}
	if _, err := parseDevicePublicKey(signingKey); err != nil {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, err
	}
	transcriptHash, err := recoverywitness.BootstrapTranscriptHash(request.Username, request.DeviceID, signingKey, rootKey)
	if err != nil {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, err
	}
	if err := recoverywitness.VerifyBootstrapDeviceProof(request.Username, request.DeviceID, identityKey, signingKey, rootKey, deviceSignature, transcriptHash[:]); err != nil {
		return preparedAuthorityBootstrap{}, enrollmentauthority.BootstrapRequest{}, err
	}
	prepared := preparedAuthorityBootstrap{username: request.Username, deviceID: request.DeviceID, identityKey: identityKey, signingKey: signingKey, rootKey: rootKey, deviceSig: deviceSignature, transcriptHash: append([]byte(nil), transcriptHash[:]...)}
	authorityRequest := enrollmentauthority.BootstrapRequest{
		IdempotencyKey: request.IdempotencyKey, Username: request.Username, DeviceID: request.DeviceID,
		DeviceIdentityPublicKey: request.IdentityPublicKey, DeviceSigningPublicKey: request.SigningPublicKey,
		AccountRootSigningPublicKey: request.AccountRootSigningPublicKey,
		DeviceBindingSignature:      request.DeviceBindingSignature,
		BootstrapTranscriptSHA256:   base64.RawURLEncoding.EncodeToString(transcriptHash[:]),
	}
	return prepared, authorityRequest, nil
}

func validateAuthorityAttestation(attestation recoverywitness.BootstrapAttestation, prepared preparedAuthorityBootstrap) error {
	if _, err := attestation.CanonicalPayload(); err != nil {
		return err
	}
	identityKey, err := decodeAuthorityBase64(attestation.DeviceIdentityPublicKey, 1, 512)
	if err != nil {
		return err
	}
	signingKey, err := decodeAuthorityBase64(attestation.DeviceSigningPublicKey, 1, 512)
	if err != nil {
		return err
	}
	rootKey, err := decodeAuthorityBase64(attestation.AccountRootSigningPublicKey, 32, 32)
	if err != nil {
		return err
	}
	attestedDeviceSig, sigErr := decodeAuthorityBase64(attestation.DeviceBindingSignature, 8, 80)
	if sigErr != nil {
		return sigErr
	}
	attestedTranscriptHash, hashErr := decodeAuthorityBase64(attestation.BootstrapTranscriptSHA256, 32, 32)
	if hashErr != nil {
		return hashErr
	}
	if attestation.Username != prepared.username || attestation.DeviceID != prepared.deviceID ||
		attestation.IssuerID == "" || attestation.IssuerKeyID == "" || attestation.WitnessID == "" ||
		attestation.AccountID == "" || attestation.BootstrapEventID == "" ||
		subtle.ConstantTimeCompare(attestedDeviceSig, prepared.deviceSig) != 1 ||
		subtle.ConstantTimeCompare(attestedTranscriptHash, prepared.transcriptHash) != 1 ||
		subtle.ConstantTimeCompare(identityKey, prepared.identityKey) != 1 ||
		subtle.ConstantTimeCompare(signingKey, prepared.signingKey) != 1 ||
		subtle.ConstantTimeCompare(rootKey, prepared.rootKey) != 1 {
		return errors.New("Enrollment Authority response does not bind the submitted device keys")
	}
	return nil
}

func decodeAuthorityBase64(value string, minLength, maxLength int) ([]byte, error) {
	if value == "" || len(value) > base64.RawURLEncoding.EncodedLen(maxLength)+1 {
		return nil, errors.New("invalid base64url field")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) < minLength || len(decoded) > maxLength || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("non-canonical base64url field")
	}
	return decoded, nil
}

func (a *API) authorityBootstrapAlreadyStored(ctx context.Context, attestation recoverywitness.BootstrapAttestation, prepared preparedAuthorityBootstrap) bool {
	accountID, identityKey, err := a.store.FindAccountIdentity(ctx, attestation.Username)
	if err != nil || accountID != attestation.AccountID || subtle.ConstantTimeCompare(identityKey, prepared.identityKey) != 1 {
		return false
	}
	rootKey, err := a.store.GetAccountRootSigningPublicKey(ctx, accountID)
	if err != nil || subtle.ConstantTimeCompare(rootKey, prepared.rootKey) != 1 {
		return false
	}
	device, err := a.store.FindDevice(ctx, accountID, attestation.DeviceID)
	if err != nil || device.ID != attestation.DeviceID || device.AccountID != accountID || subtle.ConstantTimeCompare(device.SigningKey, prepared.signingKey) != 1 {
		return false
	}
	return true
}

func decodeAuthorityBootstrapJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		writeError(w, http.StatusUnsupportedMediaType, "application_json_required")
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "application_json_required")
		return false
	}
	contentEncodings := r.Header.Values("Content-Encoding")
	if len(contentEncodings) > 1 || (len(contentEncodings) == 1 && !strings.EqualFold(strings.TrimSpace(contentEncodings[0]), "identity")) {
		writeError(w, http.StatusUnsupportedMediaType, "content_encoding_not_supported")
		return false
	}
	if r.ContentLength > maxAuthorityBootstrapBody {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAuthorityBootstrapBody))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large")
		return false
	}
	if len(body) == 0 || !utf8.Valid(body) || rejectAuthorityDuplicateJSONKeys(body) != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "multiple_json_values")
		return false
	}
	return true
}

func rejectAuthorityDuplicateJSONKeys(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := scanAuthorityJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func scanAuthorityJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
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
			if _, duplicate := seen[key]; duplicate {
				return errors.New("duplicate JSON object key")
			}
			seen[key] = struct{}{}
			if err := scanAuthorityJSONValue(decoder); err != nil {
				return err
			}
		}
		closeToken, err := decoder.Token()
		if err != nil || closeToken != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for decoder.More() {
			if err := scanAuthorityJSONValue(decoder); err != nil {
				return err
			}
		}
		closeToken, err := decoder.Token()
		if err != nil || closeToken != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}
