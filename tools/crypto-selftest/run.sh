#!/usr/bin/env sh
set -eu

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
BCPROV_JAR="${BCPROV_JAR:-}"
if [ -z "$BCPROV_JAR" ]; then
  for candidate in \
    "$HOME/.gradle/caches/modules-2/files-2.1/org.bouncycastle/bcprov-lts8on/2.73.14"/*/*.jar \
    /usr/share/java/bcprov-lts8on-2.73.14.jar \
    /usr/share/java/bcprov-1.80.jar \
    /usr/share/java/bcprov.jar; do
    if [ -f "$candidate" ]; then BCPROV_JAR="$candidate"; break; fi
  done
fi
if [ -z "$BCPROV_JAR" ] || [ ! -f "$BCPROV_JAR" ]; then
  echo "Bouncy Castle JAR not found. Set BCPROV_JAR or run the Gradle resolver in CI." >&2
  exit 2
fi

BUILD_DIR="$(mktemp -d)"
trap 'rm -rf "$BUILD_DIR"' EXIT INT TERM
MAIN_DIR="$ROOT_DIR/app/src/main/java/org/keel/messenger/crypto"
TEST_DIR="$ROOT_DIR/tools/crypto-selftest"

javac --release 17 -cp "$BCPROV_JAR" -d "$BUILD_DIR" \
  "$MAIN_DIR/AccountRecoveryKeyBundle.java" \
  "$MAIN_DIR/RecoveryEnvelopeCrypto.java" \
  "$MAIN_DIR/DeviceArchiveKeyEnvelopeCrypto.java" \
  "$MAIN_DIR/RootRecoveryPayload.java" \
  "$MAIN_DIR/AccountRootEd25519.java" \
  "$MAIN_DIR/RecoveryEnvelopeUploadPayload.java"

javac --release 17 -cp "$BUILD_DIR:$BCPROV_JAR" -d "$BUILD_DIR" \
  "$TEST_DIR/CryptoEnvelopeSelfTest.java" \
  "$TEST_DIR/RootRecoveryPayloadSelfTest.java" \
  "$TEST_DIR/AccountRootEd25519BcSelfTest.java"

java -cp "$BUILD_DIR:$BCPROV_JAR" org.keel.messenger.crypto.CryptoEnvelopeSelfTest
java -cp "$BUILD_DIR:$BCPROV_JAR" org.keel.messenger.crypto.RootRecoveryPayloadSelfTest
java -cp "$BUILD_DIR:$BCPROV_JAR" org.keel.messenger.crypto.AccountRootEd25519BcSelfTest
