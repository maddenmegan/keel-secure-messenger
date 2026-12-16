// Package bootstrapprotocol defines the canonical device proof transcript used
// by the first-device account bootstrap flow.
package bootstrapprotocol

import (
	"encoding/base64"
	"fmt"
)

// DeviceBindingPayloadV2 returns the exact V2 transcript bound by the first
// device identity key. Keep this helper shared by the API and test clients so
// the wire proof cannot silently drift between implementations.
func DeviceBindingPayloadV2(username, deviceID string, signingPublicKey, rootSigningPublicKey []byte) []byte {
	return []byte(fmt.Sprintf("KEEL-DEVICE-BOOTSTRAP-V2\n%s\n%s\n%s\n%s",
		username,
		deviceID,
		base64.RawURLEncoding.EncodeToString(signingPublicKey),
		base64.RawURLEncoding.EncodeToString(rootSigningPublicKey),
	))
}
