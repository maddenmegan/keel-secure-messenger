package bootstrapprotocol

import (
	"encoding/base64"
	"testing"
)

func TestDeviceBindingPayloadV2IsCanonical(t *testing.T) {
	signing := []byte{0x01, 0xfb}
	root := []byte{0x02, 0xff}
	got := string(DeviceBindingPayloadV2("alice", "device_123456", signing, root))
	want := "KEEL-DEVICE-BOOTSTRAP-V2\nalice\ndevice_123456\n" +
		base64.RawURLEncoding.EncodeToString(signing) + "\n" +
		base64.RawURLEncoding.EncodeToString(root)
	if got != want {
		t.Fatalf("V2 bootstrap payload mismatch\nwant: %q\n got: %q", want, got)
	}
}
