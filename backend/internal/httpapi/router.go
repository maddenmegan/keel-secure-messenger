package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"example.org/keel/backend/internal/bootstrapprotocol"
	"example.org/keel/backend/internal/enrollmentauthority"
	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/store"
)

const (
	maxJSONBody          = 96 * 1024
	maxCiphertext        = 64 * 1024
	challengeTTL         = 2 * time.Minute
	recoveryChallengeTTL = 5 * time.Minute
	sessionTTL           = 15 * time.Minute
	messageTTL           = 7 * 24 * time.Hour
)

var (
	usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)
	opaqueIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{8,80}$`)
)

type Config struct {
	RegistrationToken  string
	StorageMode        string
	Now                func() time.Time
	BootstrapAuthority EnrollmentBootstrapper
	BootstrapWitness   BootstrapWitnessRegistrar
}

type EnrollmentBootstrapper interface {
	Issue(context.Context, enrollmentauthority.BootstrapRequest) (recoverywitness.BootstrapAttestation, error)
}

type BootstrapWitnessRegistrar interface {
	Register(context.Context, recoverywitness.BootstrapAttestation) error
}

type API struct {
	store              store.Store
	registrationToken  string
	storageMode        string
	now                func() time.Time
	limiter            *ipLimiter
	bootstrapAuthority EnrollmentBootstrapper
	bootstrapWitness   BootstrapWitnessRegistrar
}

type authContextKey struct{}
type authContext struct{ AccountID, DeviceID string }

func NewRouter(data store.Store, cfg Config) http.Handler {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	storageMode := cfg.StorageMode
	if storageMode == "" {
		storageMode = "ephemeral-memory"
	}
	api := &API{store: data, registrationToken: cfg.RegistrationToken, storageMode: storageMode, now: now, limiter: newIPLimiter(), bootstrapAuthority: cfg.BootstrapAuthority, bootstrapWitness: cfg.BootstrapWitness}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", api.healthz)
	mux.HandleFunc("GET /readyz", api.readyz)
	mux.HandleFunc("POST /v1/accounts/bootstrap", api.bootstrapAccount)
	mux.HandleFunc("POST /v2/accounts/bootstrap", api.bootstrapAccountWithAuthority)
	mux.HandleFunc("POST /v1/auth/challenges", api.createChallenge)
	mux.HandleFunc("POST /v1/auth/verify", api.verifyChallenge)
	mux.HandleFunc("POST /v1/recovery/challenges", api.createRecoveryChallenge)
	mux.HandleFunc("POST /v1/recovery/complete", api.completeRecovery)
	mux.HandleFunc("POST /v2/recovery/challenges", api.createRootRecoveryChallenge)
	mux.HandleFunc("POST /v2/recovery/complete", api.completeRootRecovery)
	mux.Handle("PUT /v2/recovery/envelope", api.withAuth(http.HandlerFunc(api.saveRecoveryEnvelope)))
	mux.HandleFunc("POST /v2/recovery/envelope/restore", api.restoreRecoveryEnvelope)
	mux.Handle("GET /v1/me", api.withAuth(http.HandlerFunc(api.me)))
	mux.Handle("POST /v1/devices", api.withAuth(http.HandlerFunc(api.addDevice)))
	mux.Handle("GET /v1/devices", api.withAuth(http.HandlerFunc(api.listDevices)))
	mux.Handle("POST /v1/mailbox/messages", api.withAuth(http.HandlerFunc(api.sendMessage)))
	mux.Handle("GET /v1/mailbox/messages", api.withAuth(http.HandlerFunc(api.listMessages)))
	mux.Handle("DELETE /v1/mailbox/messages/{messageID}", api.withAuth(http.HandlerFunc(api.ackMessage)))
	mux.Handle("DELETE /v1/devices/{deviceID}", api.withAuth(http.HandlerFunc(api.revokeDevice)))
	return api.securityHeaders(mux)
}

type errorResponse struct {
	Error string `json:"error"`
}

func (a *API) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "keel-api", "timestamp": a.now().UTC().Format(time.RFC3339)})
}
func (a *API) readyz(w http.ResponseWriter, r *http.Request) {
	if a.bootstrapAuthority != nil || a.bootstrapWitness != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		err := a.checkBootstrapDependencyReadiness(ctx)
		cancel()
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "not-ready", "error": "bootstrap_trust_services_unavailable",
			})
			return
		}
	}
	if pinger, ok := a.store.(interface{ Ping(context.Context) error }); ok {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pinger.Ping(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"status": "not-ready", "storage": a.storageMode, "error": "database_unavailable",
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ready", "storage": a.storageMode,
			"note": "database is reachable; this endpoint does not certify full production security readiness",
		})
		return
	}

	warning := "development-only storage; do not deploy for real users"
	if a.storageMode == "ephemeral-memory" {
		warning = "ephemeral storage: data is lost on restart; do not deploy for real users"
	} else if a.storageMode == "development-file-snapshot" {
		warning = "single-instance development snapshot; not encrypted at rest or suitable for production"
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "development-only", "storage": a.storageMode, "warning": warning})
}

type bootstrapDependencyReadiness interface{ Ready(context.Context) error }

func (a *API) checkBootstrapDependencyReadiness(ctx context.Context) error {
	if a.bootstrapAuthority == nil || a.bootstrapWitness == nil {
		return errors.New("both Enrollment Authority and Witness are required")
	}
	authority, ok := a.bootstrapAuthority.(bootstrapDependencyReadiness)
	if !ok {
		return errors.New("Enrollment Authority readiness contract is unavailable")
	}
	witness, ok := a.bootstrapWitness.(bootstrapDependencyReadiness)
	if !ok {
		return errors.New("Witness readiness contract is unavailable")
	}
	if err := authority.Ready(ctx); err != nil {
		return err
	}
	return witness.Ready(ctx)
}

func (a *API) bootstrapAccount(w http.ResponseWriter, r *http.Request) {
	// When the independent Enrollment Authority + Witness route is enabled,
	// the legacy operator-token route must not remain a parallel identity issuer.
	if a.bootstrapAuthority != nil || a.bootstrapWitness != nil {
		writeError(w, http.StatusGone, "legacy_bootstrap_disabled")
		return
	}
	// Count failed attempts too. Applying this only after token validation would
	// leave the operator registration secret open to unlimited online guessing.
	if !a.allow(r, "bootstrap", 3, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	if a.registrationToken == "" {
		writeError(w, http.StatusServiceUnavailable, "registration_disabled")
		return
	}
	provided := r.Header.Get("X-Registration-Token")
	if len(provided) != len(a.registrationToken) || subtle.ConstantTimeCompare([]byte(provided), []byte(a.registrationToken)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid_registration_token")
		return
	}
	var req struct {
		Username                    string `json:"username"`
		DeviceID                    string `json:"device_id"`
		SigningPublicKey            string `json:"signing_public_key"`
		IdentityPublicKey           string `json:"identity_public_key"`
		DeviceBindingSignature      string `json:"device_binding_signature"`
		AccountRootSigningPublicKey string `json:"account_root_signing_public_key"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	username := strings.ToLower(strings.TrimSpace(req.Username))
	if !usernamePattern.MatchString(username) {
		writeError(w, http.StatusBadRequest, "invalid_username")
		return
	}
	if !opaqueIDPattern.MatchString(req.DeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id")
		return
	}
	signingKey, err1 := base64.RawURLEncoding.DecodeString(req.SigningPublicKey)
	identityKey, err2 := base64.RawURLEncoding.DecodeString(req.IdentityPublicKey)
	bindingSignature, err3 := base64.RawURLEncoding.DecodeString(req.DeviceBindingSignature)
	if err1 != nil || err2 != nil || err3 != nil || len(signingKey) > 256 || len(identityKey) > 256 || len(bindingSignature) < 8 || len(bindingSignature) > 80 {
		writeError(w, http.StatusBadRequest, "invalid_public_key_or_binding")
		return
	}
	if _, err := parseDevicePublicKey(signingKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_signing_public_key")
		return
	}
	if _, err := parseDevicePublicKey(identityKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_identity_public_key")
		return
	}
	var rootSigningPublicKey []byte
	if req.AccountRootSigningPublicKey != "" {
		decodedRootKey, decodeErr := base64.RawURLEncoding.DecodeString(req.AccountRootSigningPublicKey)
		if decodeErr != nil || len(decodedRootKey) != ed25519.PublicKeySize {
			writeError(w, http.StatusBadRequest, "invalid_account_root_public_key")
			return
		}
		rootSigningPublicKey = append([]byte(nil), decodedRootKey...)
		if !verifyDeviceSignature(identityKey, deviceBootstrapPayloadV2(username, req.DeviceID, signingKey, rootSigningPublicKey), bindingSignature) {
			writeError(w, http.StatusUnauthorized, "invalid_device_binding")
			return
		}
	} else if !verifyDeviceSignature(identityKey, deviceBootstrapPayload(username, req.DeviceID, signingKey), bindingSignature) {
		writeError(w, http.StatusUnauthorized, "invalid_device_binding")
		return
	}
	now := a.now().UTC()
	accountID, err := randomID(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "account_creation_failed")
		return
	}
	account := store.Account{ID: accountID, Username: username, IdentityPublicKey: append([]byte(nil), identityKey...), RootSigningPublicKey: append([]byte(nil), rootSigningPublicKey...), CreatedAt: now}
	device := store.Device{ID: req.DeviceID, AccountID: account.ID, SigningKey: append([]byte(nil), signingKey...), CreatedAt: now}
	if err := a.store.CreateAccount(r.Context(), account, device); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "username_or_device_unavailable")
		} else {
			writeError(w, http.StatusInternalServerError, "account_creation_failed")
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"account_id": account.ID, "username": account.Username, "device_id": device.ID, "created_at": now.Format(time.RFC3339)})
}

func (a *API) createChallenge(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "challenge", 20, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req struct {
		Identifier string `json:"identifier"`
		DeviceID   string `json:"device_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Identifier = strings.TrimSpace(req.Identifier)
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	if req.Identifier == "" || req.DeviceID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	device, err := a.store.FindDevice(r.Context(), req.Identifier, req.DeviceID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "authentication_failed")
		return
	}
	challengeBytes := make([]byte, 32)
	if _, err := rand.Read(challengeBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "challenge_unavailable")
		return
	}
	challengeID, err := randomID(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "challenge_unavailable")
		return
	}
	challenge := store.Challenge{ID: challengeID, AccountID: device.AccountID, DeviceID: device.ID, Value: challengeBytes, ExpiresAt: a.now().Add(challengeTTL)}
	if err := a.store.CreateChallenge(r.Context(), challenge); err != nil {
		writeError(w, http.StatusInternalServerError, "challenge_unavailable")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"challenge_id": challenge.ID, "challenge": base64.RawURLEncoding.EncodeToString(challengeBytes), "expires_at": challenge.ExpiresAt.UTC().Format(time.RFC3339), "signing_context": "KEEL-AUTH-V1"})
}

func (a *API) verifyChallenge(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "verify", 10, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req struct {
		Identifier  string `json:"identifier"`
		DeviceID    string `json:"device_id"`
		ChallengeID string `json:"challenge_id"`
		Signature   string `json:"signature"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	device, err := a.store.FindDevice(r.Context(), strings.TrimSpace(req.Identifier), strings.TrimSpace(req.DeviceID))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "authentication_failed")
		return
	}
	challenge, err := a.store.GetChallenge(r.Context(), req.ChallengeID)
	now := a.now().UTC()
	if err != nil || challenge.AccountID != device.AccountID || challenge.DeviceID != device.ID || challenge.UsedAt != nil || !now.Before(challenge.ExpiresAt) {
		writeError(w, http.StatusUnauthorized, "authentication_failed")
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(req.Signature)
	if err != nil || len(sig) < 8 || len(sig) > 80 {
		writeError(w, http.StatusUnauthorized, "authentication_failed")
		return
	}
	signed := authSigningPayload(device.AccountID, device.ID, challenge.ID, challenge.Value)
	if !verifyDeviceSignature(device.SigningKey, signed, sig) {
		writeError(w, http.StatusUnauthorized, "authentication_failed")
		return
	}
	if err := a.store.ConsumeChallenge(r.Context(), challenge.ID, now); err != nil {
		writeError(w, http.StatusUnauthorized, "authentication_failed")
		return
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "session_unavailable")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256([]byte(token))
	session := store.Session{TokenHash: tokenHash, AccountID: device.AccountID, DeviceID: device.ID, CreatedAt: now, ExpiresAt: now.Add(sessionTTL)}
	if err := a.store.CreateSession(r.Context(), session); err != nil {
		writeError(w, http.StatusInternalServerError, "session_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int(sessionTTL.Seconds()), "account_id": device.AccountID, "device_id": device.ID})
}

// createRootRecoveryChallenge starts Emergency Recovery v2. The account-root
// Ed25519 public key must have been bound at account bootstrap. Unknown and
// legacy accounts receive the same response shape; only accounts with a root
// key get a persisted challenge that can later be completed.
func (a *API) createRootRecoveryChallenge(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "root-recovery-start", 4, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req struct {
		Identifier       string `json:"identifier"`
		DeviceID         string `json:"device_id"`
		SigningPublicKey string `json:"signing_public_key"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" || len(identifier) > 128 || !opaqueIDPattern.MatchString(req.DeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_recovery_request")
		return
	}
	deviceSigningKey, err := base64.RawURLEncoding.DecodeString(req.SigningPublicKey)
	if err != nil || len(deviceSigningKey) > 256 {
		writeError(w, http.StatusBadRequest, "invalid_recovery_request")
		return
	}
	if _, err := parseDevicePublicKey(deviceSigningKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_signing_public_key")
		return
	}
	challengeValue := make([]byte, 32)
	if _, err := rand.Read(challengeValue); err != nil {
		writeError(w, http.StatusInternalServerError, "recovery_unavailable")
		return
	}
	challengeID, err := randomID(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "recovery_unavailable")
		return
	}
	expiresAt := a.now().UTC().Add(recoveryChallengeTTL)
	accountID, _, lookupErr := a.store.FindAccountIdentity(r.Context(), identifier)
	if lookupErr == nil {
		rootPublicKey, keyErr := a.store.GetAccountRootSigningPublicKey(r.Context(), accountID)
		if keyErr == nil && len(rootPublicKey) == ed25519.PublicKeySize {
			challenge := store.RecoveryChallenge{
				ID: challengeID, AccountID: accountID, DeviceID: req.DeviceID,
				SigningKey: append([]byte(nil), deviceSigningKey...), Value: challengeValue,
				ExpiresAt: expiresAt,
			}
			if err := a.store.CreateRecoveryChallenge(r.Context(), challenge); err != nil {
				writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
				return
			}
		} else if keyErr != nil && !errors.Is(keyErr, store.ErrNotFound) {
			writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
			return
		}
	} else if !errors.Is(lookupErr, store.ErrNotFound) {
		writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status": "accepted", "challenge_id": challengeID,
		"challenge":       base64.RawURLEncoding.EncodeToString(challengeValue),
		"expires_at":      expiresAt.Format(time.RFC3339),
		"signing_context": "KEEL-ROOT-RECOVERY-ENROLL-V2",
		"message":         "If the account has an enrolled root key, continue with the locally recovered account root signing key.",
	})
}

// completeRootRecovery verifies a domain-separated Ed25519 signature made by
// the account root seed recovered locally by the client. The recovery secret
// and root private seed never reach this API.
func (a *API) completeRootRecovery(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "root-recovery-complete", 5, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req struct {
		ChallengeID   string `json:"challenge_id"`
		RootSignature string `json:"root_signature"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !opaqueIDPattern.MatchString(req.ChallengeID) {
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	}
	challenge, err := a.store.GetRecoveryChallenge(r.Context(), req.ChallengeID)
	now := a.now().UTC()
	if err != nil || challenge.UsedAt != nil || !now.Before(challenge.ExpiresAt) {
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(req.RootSignature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	}
	rootPublicKey, err := a.store.GetAccountRootSigningPublicKey(r.Context(), challenge.AccountID)
	if err != nil || len(rootPublicKey) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(rootPublicKey), rootRecoverySigningPayload(challenge), signature) {
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "recovery_unavailable")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256([]byte(token))
	device := store.Device{ID: challenge.DeviceID, AccountID: challenge.AccountID, SigningKey: append([]byte(nil), challenge.SigningKey...), CreatedAt: now}
	session := store.Session{TokenHash: tokenHash, AccountID: challenge.AccountID, DeviceID: challenge.DeviceID, CreatedAt: now, ExpiresAt: now.Add(sessionTTL)}
	if err := a.store.CompleteRecovery(r.Context(), challenge.ID, device, session, now); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "device_already_registered")
		case errors.Is(err, store.ErrUsed), errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusUnauthorized, "recovery_failed")
		default:
			writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "recovered", "access_token": token, "token_type": "Bearer",
		"expires_in": int(sessionTTL.Seconds()), "account_id": device.AccountID, "device_id": device.ID,
		"previous_devices_revoked": true, "recovery_protocol": 2,
	})
}

// saveRecoveryEnvelope stores a client-encrypted account recovery envelope.
// The authenticated device may submit only the ciphertext and public KDF fields.
func (a *API) saveRecoveryEnvelope(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "recovery-envelope-save", 3, time.Hour) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	auth := r.Context().Value(authContextKey{}).(authContext)
	var req struct {
		KeyVersion    int             `json:"key_version"`
		EnvelopeSuite string          `json:"envelope_suite"`
		KDFSuite      string          `json:"kdf_suite"`
		KDFParameters json.RawMessage `json:"kdf_parameters"`
		Salt          string          `json:"kdf_salt"`
		Nonce         string          `json:"nonce"`
		Ciphertext    string          `json:"wrapped_root_key"`
		RootSignature string          `json:"root_signature"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.KeyVersion < 1 || req.KeyVersion > 1_000_000 ||
		req.EnvelopeSuite != "AES-256-GCM" || req.KDFSuite != "HKDF-SHA-256" {
		writeError(w, http.StatusBadRequest, "invalid_recovery_envelope")
		return
	}
	var params struct {
		FormatVersion int    `json:"format_version"`
		HKDFInfo      string `json:"hkdf_info"`
	}
	paramsDecoder := json.NewDecoder(bytes.NewReader(req.KDFParameters))
	paramsDecoder.DisallowUnknownFields()
	if len(req.KDFParameters) == 0 || len(req.KDFParameters) > 1024 ||
		paramsDecoder.Decode(&params) != nil || params.FormatVersion != 1 ||
		params.HKDFInfo != "KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1" {
		writeError(w, http.StatusBadRequest, "invalid_recovery_kdf_parameters")
		return
	}
	var extra any
	if paramsDecoder.Decode(&extra) != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_recovery_kdf_parameters")
		return
	}
	canonicalKDFParameters, marshalErr := json.Marshal(params)
	if marshalErr != nil || !bytes.Equal(canonicalKDFParameters, req.KDFParameters) {
		writeError(w, http.StatusBadRequest, "non_canonical_recovery_kdf_parameters")
		return
	}
	salt, saltErr := base64.RawURLEncoding.DecodeString(req.Salt)
	nonce, nonceErr := base64.RawURLEncoding.DecodeString(req.Nonce)
	ciphertext, ciphertextErr := base64.RawURLEncoding.DecodeString(req.Ciphertext)
	if saltErr != nil || nonceErr != nil || ciphertextErr != nil ||
		len(salt) != 32 || len(nonce) != 12 || len(ciphertext) != 89 {
		writeError(w, http.StatusBadRequest, "invalid_recovery_envelope_fields")
		return
	}
	defer func() {
		for i := range salt {
			salt[i] = 0
		}
		for i := range nonce {
			nonce[i] = 0
		}
		for i := range ciphertext {
			ciphertext[i] = 0
		}
	}()
	envelope := store.RecoveryEnvelope{
		AccountID: auth.AccountID, KeyVersion: req.KeyVersion,
		EnvelopeSuite: req.EnvelopeSuite, KDFSuite: req.KDFSuite,
		KDFParameters: append([]byte(nil), req.KDFParameters...), Salt: salt,
		Nonce: nonce, Ciphertext: ciphertext, CreatedAt: a.now().UTC(),
	}
	rootSignature, signatureErr := base64.RawURLEncoding.DecodeString(req.RootSignature)
	rootPublicKey, rootKeyErr := a.store.GetAccountRootSigningPublicKey(r.Context(), auth.AccountID)
	if signatureErr != nil || len(rootSignature) != ed25519.SignatureSize || rootKeyErr != nil ||
		len(rootPublicKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(ed25519.PublicKey(rootPublicKey), recoveryEnvelopeSigningPayload(envelope), rootSignature) {
		writeError(w, http.StatusUnauthorized, "invalid_recovery_envelope_authorization")
		return
	}
	envelope.RootSignature = append([]byte(nil), rootSignature...)
	defer func() {
		for i := range rootSignature {
			rootSignature[i] = 0
		}
	}()
	if err := a.store.SaveRecoveryEnvelope(r.Context(), envelope); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "recovery_envelope_version_conflict")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusConflict, "root_recovery_not_enabled")
		default:
			writeError(w, http.StatusServiceUnavailable, "recovery_envelope_unavailable")
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"status": "stored", "key_version": envelope.KeyVersion,
		"created_at": envelope.CreatedAt.Format(time.RFC3339),
	})
}

// restoreRecoveryEnvelope releases only the encrypted envelope to a client
// holding a live, unconsumed recovery challenge and the exact challenge bytes.
// The 256-bit challenge is a short-lived capability; the server still cannot
// decrypt the envelope or observe the recovery secret.
func (a *API) restoreRecoveryEnvelope(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "recovery-envelope-restore", 8, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !opaqueIDPattern.MatchString(req.ChallengeID) {
		writeError(w, http.StatusNotFound, "recovery_envelope_unavailable")
		return
	}
	challengeBytes, decodeErr := base64.RawURLEncoding.DecodeString(req.Challenge)
	if decodeErr != nil || len(challengeBytes) != 32 {
		writeError(w, http.StatusNotFound, "recovery_envelope_unavailable")
		return
	}
	defer func() {
		for i := range challengeBytes {
			challengeBytes[i] = 0
		}
	}()
	challenge, err := a.store.GetRecoveryChallenge(r.Context(), req.ChallengeID)
	now := a.now().UTC()
	if err != nil || challenge.UsedAt != nil || !now.Before(challenge.ExpiresAt) ||
		subtle.ConstantTimeCompare(challenge.Value, challengeBytes) != 1 {
		writeError(w, http.StatusNotFound, "recovery_envelope_unavailable")
		return
	}
	envelope, err := a.store.GetActiveRecoveryEnvelope(r.Context(), challenge.AccountID)
	if err != nil {
		writeError(w, http.StatusNotFound, "recovery_envelope_unavailable")
		return
	}
	if len(envelope.RootSignature) != ed25519.SignatureSize {
		// A legacy envelope accepted before root signatures were persisted may
		// still be present. Fail closed rather than returning unverifiable data.
		writeError(w, http.StatusConflict, "recovery_envelope_requires_signed_rotation")
		return
	}
	if rootPublicKey, keyErr := a.store.GetAccountRootSigningPublicKey(r.Context(), challenge.AccountID); keyErr != nil ||
		len(rootPublicKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(ed25519.PublicKey(rootPublicKey), recoveryEnvelopeSigningPayload(envelope), envelope.RootSignature) {
		writeError(w, http.StatusServiceUnavailable, "recovery_envelope_integrity_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key_version":      envelope.KeyVersion,
		"envelope_suite":   envelope.EnvelopeSuite,
		"kdf_suite":        envelope.KDFSuite,
		"kdf_parameters":   json.RawMessage(envelope.KDFParameters),
		"kdf_salt":         base64.RawURLEncoding.EncodeToString(envelope.Salt),
		"nonce":            base64.RawURLEncoding.EncodeToString(envelope.Nonce),
		"wrapped_root_key": base64.RawURLEncoding.EncodeToString(envelope.Ciphertext),
		"root_signature":   base64.RawURLEncoding.EncodeToString(envelope.RootSignature),
		"created_at":       envelope.CreatedAt.UTC().Format(time.RFC3339),
	})
}

// createRecoveryChallenge starts a new-device recovery flow. Existing and
// unknown accounts receive the same response shape to reduce account
// enumeration. For unknown accounts a deliberately unpersisted dummy
// challenge is returned; completion then fails with the same generic error.
func (a *API) createRecoveryChallenge(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "recovery-start", 4, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req struct {
		Identifier       string `json:"identifier"`
		DeviceID         string `json:"device_id"`
		SigningPublicKey string `json:"signing_public_key"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" || len(identifier) > 128 || !opaqueIDPattern.MatchString(req.DeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_recovery_request")
		return
	}
	signingKey, err := base64.RawURLEncoding.DecodeString(req.SigningPublicKey)
	if err != nil || len(signingKey) > 256 {
		writeError(w, http.StatusBadRequest, "invalid_recovery_request")
		return
	}
	if _, err := parseDevicePublicKey(signingKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_signing_public_key")
		return
	}
	challengeBytes := make([]byte, 32)
	if _, err := rand.Read(challengeBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "recovery_unavailable")
		return
	}
	challengeID, err := randomID(16)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "recovery_unavailable")
		return
	}
	expiresAt := a.now().UTC().Add(recoveryChallengeTTL)
	accountID, _, lookupErr := a.store.FindAccountIdentity(r.Context(), identifier)
	if lookupErr == nil {
		// Root-enrolled accounts must use recovery v2. Do not persist a v1
		// challenge for them; this prevents a downgrade to the legacy device
		// identity key after the account root authority has been enrolled.
		_, rootErr := a.store.GetAccountRootSigningPublicKey(r.Context(), accountID)
		if errors.Is(rootErr, store.ErrNotFound) {
			challenge := store.RecoveryChallenge{
				ID: challengeID, AccountID: accountID, DeviceID: req.DeviceID,
				SigningKey: append([]byte(nil), signingKey...), Value: challengeBytes,
				ExpiresAt: expiresAt,
			}
			if err := a.store.CreateRecoveryChallenge(r.Context(), challenge); err != nil {
				writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
				return
			}
		} else if rootErr != nil {
			writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
			return
		}
	} else if !errors.Is(lookupErr, store.ErrNotFound) {
		writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":          "accepted",
		"challenge_id":    challengeID,
		"challenge":       base64.RawURLEncoding.EncodeToString(challengeBytes),
		"expires_at":      expiresAt.Format(time.RFC3339),
		"signing_context": "KEEL-RECOVERY-ENROLL-V1",
		"message":         "If the account exists, continue with the locally recovered account identity key.",
	})
}

// completeRecovery proves possession of the recovered account identity key,
// then atomically consumes the challenge, enrolls the new device, and creates
// its short-lived session. Recovery material is verified only on the client.
func (a *API) completeRecovery(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "recovery-complete", 5, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Signature   string `json:"signature"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !opaqueIDPattern.MatchString(req.ChallengeID) {
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	}
	challenge, err := a.store.GetRecoveryChallenge(r.Context(), req.ChallengeID)
	if err != nil || challenge.UsedAt != nil || !a.now().Before(challenge.ExpiresAt) {
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(req.Signature)
	if err != nil || len(signature) < 8 || len(signature) > 80 {
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	}
	if _, rootErr := a.store.GetAccountRootSigningPublicKey(r.Context(), challenge.AccountID); rootErr == nil {
		// Root-enrolled accounts cannot fall back to the weaker per-install
		// identity-key recovery protocol.
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	} else if !errors.Is(rootErr, store.ErrNotFound) {
		writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
		return
	}
	identityKey, err := a.store.GetAccountIdentityKey(r.Context(), challenge.AccountID)
	if err != nil || !verifyDeviceSignature(identityKey, recoverySigningPayload(challenge), signature) {
		writeError(w, http.StatusUnauthorized, "recovery_failed")
		return
	}
	now := a.now().UTC()
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "recovery_unavailable")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256([]byte(token))
	device := store.Device{ID: challenge.DeviceID, AccountID: challenge.AccountID, SigningKey: append([]byte(nil), challenge.SigningKey...), CreatedAt: now}
	session := store.Session{TokenHash: tokenHash, AccountID: challenge.AccountID, DeviceID: challenge.DeviceID, CreatedAt: now, ExpiresAt: now.Add(sessionTTL)}
	if err := a.store.CompleteRecovery(r.Context(), challenge.ID, device, session, now); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "device_already_registered")
		case errors.Is(err, store.ErrUsed), errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusUnauthorized, "recovery_failed")
		default:
			writeError(w, http.StatusServiceUnavailable, "recovery_unavailable")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "recovered", "access_token": token, "token_type": "Bearer",
		"expires_in": int(sessionTTL.Seconds()), "account_id": device.AccountID, "device_id": device.ID,
		"previous_devices_revoked": true,
	})
}

func (a *API) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
			writeError(w, http.StatusUnauthorized, "authentication_required")
			return
		}
		hash := sha256.Sum256([]byte(parts[1]))
		session, err := a.store.GetSession(r.Context(), hash, a.now())
		if err != nil {
			writeError(w, http.StatusUnauthorized, "authentication_required")
			return
		}
		ctx := context.WithValue(r.Context(), authContextKey{}, authContext{AccountID: session.AccountID, DeviceID: session.DeviceID})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	auth := r.Context().Value(authContextKey{}).(authContext)
	writeJSON(w, http.StatusOK, map[string]string{"account_id": auth.AccountID, "device_id": auth.DeviceID})
}

// addDevice lets an already-authenticated device authorize a new device's
// signing public key with the account identity key. The identity private key
// never needs to leave the existing trusted device.
func (a *API) addDevice(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "device-link", 5, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	auth := r.Context().Value(authContextKey{}).(authContext)
	var req struct {
		DeviceID               string `json:"device_id"`
		SigningPublicKey       string `json:"signing_public_key"`
		DeviceBindingSignature string `json:"device_binding_signature"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !opaqueIDPattern.MatchString(req.DeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_device_id")
		return
	}
	signingKey, keyErr := base64.RawURLEncoding.DecodeString(req.SigningPublicKey)
	bindingSignature, signatureErr := base64.RawURLEncoding.DecodeString(req.DeviceBindingSignature)
	if keyErr != nil || signatureErr != nil || len(signingKey) > 256 || len(bindingSignature) < 8 || len(bindingSignature) > 80 {
		writeError(w, http.StatusBadRequest, "invalid_device_binding")
		return
	}
	if _, err := parseDevicePublicKey(signingKey); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_signing_public_key")
		return
	}
	identityKey, err := a.store.GetAccountIdentityKey(r.Context(), auth.AccountID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "device_approval_failed")
		return
	}
	if !verifyDeviceSignature(identityKey, deviceLinkPayload(auth.AccountID, req.DeviceID, signingKey), bindingSignature) {
		writeError(w, http.StatusUnauthorized, "invalid_device_approval")
		return
	}
	now := a.now().UTC()
	device := store.Device{ID: req.DeviceID, AccountID: auth.AccountID, SigningKey: append([]byte(nil), signingKey...), CreatedAt: now}
	if err := a.store.AddDevice(r.Context(), auth.AccountID, device); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "device_already_registered")
		} else {
			writeError(w, http.StatusInternalServerError, "device_approval_failed")
		}
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"device_id": device.ID, "status": "approved", "created_at": now.Format(time.RFC3339)})
}

func (a *API) listDevices(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "device-list", 30, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	auth := r.Context().Value(authContextKey{}).(authContext)
	devices, err := a.store.ListDevices(r.Context(), auth.AccountID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "devices_unavailable")
		return
	}
	response := make([]map[string]any, 0, len(devices))
	for _, device := range devices {
		var revokedAt any
		if device.RevokedAt != nil {
			revokedAt = device.RevokedAt.UTC().Format(time.RFC3339)
		}
		response = append(response, map[string]any{
			"device_id":  device.ID,
			"created_at": device.CreatedAt.UTC().Format(time.RFC3339),
			"revoked_at": revokedAt,
			"is_current": device.ID == auth.DeviceID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": response})
}

type signedEnvelope struct {
	MessageID          string `json:"message_id"`
	RecipientAccountID string `json:"recipient_account_id"`
	RecipientDeviceID  string `json:"recipient_device_id"`
	Ciphertext         string `json:"ciphertext"`
	Signature          string `json:"signature"`
}

func (a *API) sendMessage(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "send", 120, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	auth := r.Context().Value(authContextKey{}).(authContext)
	var req signedEnvelope
	if !decodeJSON(w, r, &req) {
		return
	}
	if !opaqueIDPattern.MatchString(req.MessageID) || !opaqueIDPattern.MatchString(req.RecipientAccountID) || !opaqueIDPattern.MatchString(req.RecipientDeviceID) {
		writeError(w, http.StatusBadRequest, "invalid_envelope")
		return
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(req.Ciphertext)
	if err != nil || len(ciphertext) == 0 || len(ciphertext) > maxCiphertext {
		writeError(w, http.StatusBadRequest, "invalid_ciphertext")
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(req.Signature)
	if err != nil || len(signature) < 8 || len(signature) > 80 {
		writeError(w, http.StatusBadRequest, "invalid_signature")
		return
	}
	sender, err := a.store.FindDevice(r.Context(), auth.AccountID, auth.DeviceID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "authentication_required")
		return
	}
	payload := messageSigningPayload(req.MessageID, auth.AccountID, auth.DeviceID, req.RecipientAccountID, req.RecipientDeviceID, ciphertext)
	if !verifyDeviceSignature(sender.SigningKey, payload, signature) {
		writeError(w, http.StatusUnauthorized, "invalid_signature")
		return
	}
	now := a.now().UTC()
	message := store.Message{ID: req.MessageID, SenderAccountID: auth.AccountID, SenderDeviceID: auth.DeviceID, RecipientAccountID: req.RecipientAccountID, RecipientDeviceID: req.RecipientDeviceID, Ciphertext: ciphertext, Signature: signature, CreatedAt: now, ExpiresAt: now.Add(messageTTL)}
	if err := a.store.CreateMessage(r.Context(), message); err != nil {
		switch {
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "duplicate_message_id")
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "recipient_unavailable")
		default:
			writeError(w, http.StatusInternalServerError, "message_not_queued")
		}
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"message_id": req.MessageID, "status": "queued", "expires_at": message.ExpiresAt.Format(time.RFC3339)})
}

func (a *API) listMessages(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "inbox-list", 60, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	auth := r.Context().Value(authContextKey{}).(authContext)
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			writeError(w, http.StatusBadRequest, "invalid_limit")
			return
		}
		limit = parsed
	}
	messages, err := a.store.ListMessages(r.Context(), auth.AccountID, auth.DeviceID, a.now(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "inbox_unavailable")
		return
	}
	response := make([]map[string]any, 0, len(messages))
	for _, msg := range messages {
		response = append(response, map[string]any{"message_id": msg.ID, "sender_account_id": msg.SenderAccountID, "sender_device_id": msg.SenderDeviceID, "ciphertext": base64.RawURLEncoding.EncodeToString(msg.Ciphertext), "signature": base64.RawURLEncoding.EncodeToString(msg.Signature), "created_at": msg.CreatedAt.Format(time.RFC3339)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": response})
}

func (a *API) ackMessage(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "message-ack", 120, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	auth := r.Context().Value(authContextKey{}).(authContext)
	if err := a.store.AckMessage(r.Context(), auth.AccountID, auth.DeviceID, r.PathValue("messageID")); err != nil {
		writeError(w, http.StatusNotFound, "message_unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) revokeDevice(w http.ResponseWriter, r *http.Request) {
	if !a.allow(r, "device-revoke", 10, time.Minute) {
		writeError(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	auth := r.Context().Value(authContextKey{}).(authContext)
	deviceID := r.PathValue("deviceID")
	if deviceID == auth.DeviceID {
		writeError(w, http.StatusBadRequest, "cannot_revoke_current_device")
		return
	}
	if err := a.store.RevokeDevice(r.Context(), auth.AccountID, deviceID, a.now()); err != nil {
		writeError(w, http.StatusNotFound, "device_unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func deviceBootstrapPayload(username, deviceID string, signingPublicKey []byte) []byte {
	key := base64.RawURLEncoding.EncodeToString(signingPublicKey)
	return []byte(fmt.Sprintf("KEEL-DEVICE-BOOTSTRAP-V1\n%s\n%s\n%s", username, deviceID, key))
}

func deviceBootstrapPayloadV2(username, deviceID string, signingPublicKey, rootSigningPublicKey []byte) []byte {
	return bootstrapprotocol.DeviceBindingPayloadV2(username, deviceID, signingPublicKey, rootSigningPublicKey)
}

func recoveryEnvelopeSigningPayload(envelope store.RecoveryEnvelope) []byte {
	digest := sha256.Sum256(envelope.Ciphertext)
	return []byte(fmt.Sprintf("KEEL-RECOVERY-ENVELOPE-UPLOAD-V1\n%s\n%d\n%s\n%s\n%s\n%s\n%s\n%s",
		envelope.AccountID, envelope.KeyVersion, envelope.EnvelopeSuite, envelope.KDFSuite,
		base64.RawURLEncoding.EncodeToString(envelope.KDFParameters),
		base64.RawURLEncoding.EncodeToString(envelope.Salt),
		base64.RawURLEncoding.EncodeToString(envelope.Nonce),
		base64.RawURLEncoding.EncodeToString(digest[:])))
}

func rootRecoverySigningPayload(challenge store.RecoveryChallenge) []byte {
	return []byte(fmt.Sprintf("KEEL-ROOT-RECOVERY-ENROLL-V2\n%s\n%s\n%s\n%s\n%s",
		challenge.AccountID, challenge.ID, challenge.DeviceID,
		base64.RawURLEncoding.EncodeToString(challenge.SigningKey),
		base64.RawURLEncoding.EncodeToString(challenge.Value)))
}

func deviceLinkPayload(accountID, deviceID string, signingPublicKey []byte) []byte {
	key := base64.RawURLEncoding.EncodeToString(signingPublicKey)
	return []byte(fmt.Sprintf("KEEL-DEVICE-LINK-V1\n%s\n%s\n%s", accountID, deviceID, key))
}

func authSigningPayload(accountID, deviceID, challengeID string, challenge []byte) []byte {
	return []byte(fmt.Sprintf("KEEL-AUTH-V1\n%s\n%s\n%s\n%s", accountID, deviceID, challengeID, base64.RawURLEncoding.EncodeToString(challenge)))
}
func recoverySigningPayload(challenge store.RecoveryChallenge) []byte {
	return []byte(fmt.Sprintf("KEEL-RECOVERY-ENROLL-V1\n%s\n%s\n%s\n%s",
		challenge.ID, challenge.DeviceID,
		base64.RawURLEncoding.EncodeToString(challenge.SigningKey),
		base64.RawURLEncoding.EncodeToString(challenge.Value)))
}
func messageSigningPayload(messageID, senderAccountID, senderDeviceID, recipientAccountID, recipientDeviceID string, ciphertext []byte) []byte {
	digest := sha256.Sum256(ciphertext)
	return []byte(fmt.Sprintf("KEEL-MESSAGE-V1\n%s\n%s\n%s\n%s\n%s\n%s", messageID, senderAccountID, senderDeviceID, recipientAccountID, recipientDeviceID, hex.EncodeToString(digest[:])))
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	if !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "application_json_required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, errorResponse{Error: code})
}
func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func (a *API) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (a *API) allow(r *http.Request, bucket string, max int, window time.Duration) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return a.limiter.allow(bucket+"/"+host, max, window, a.now())
}

type rateWindow struct {
	start time.Time
	count int
}
type ipLimiter struct {
	mu      sync.Mutex
	windows map[string]rateWindow
}

func newIPLimiter() *ipLimiter { return &ipLimiter{windows: make(map[string]rateWindow)} }
func (l *ipLimiter) allow(key string, max int, window time.Duration, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	current := l.windows[key]
	if current.start.IsZero() || now.Sub(current.start) >= window {
		current = rateWindow{start: now}
	}
	if current.count >= max {
		l.windows[key] = current
		return false
	}
	current.count++
	l.windows[key] = current
	// Bound memory growth even if many distinct source IPs arrive inside
	// the cleanup window. This is an in-process development guard only;
	// production deployments need a shared, distributed rate limiter.
	if len(l.windows) > 4096 {
		for k, v := range l.windows {
			if now.Sub(v.start) > 2*time.Minute {
				delete(l.windows, k)
			}
		}
		for len(l.windows) > 4096 {
			var oldestKey string
			var oldest time.Time
			for k, v := range l.windows {
				if oldestKey == "" || v.start.Before(oldest) {
					oldestKey, oldest = k, v.start
				}
			}
			delete(l.windows, oldestKey)
		}
	}
	return true
}
