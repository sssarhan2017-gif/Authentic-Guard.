#!/usr/bin/env bash
# Generate the one-time Android release signing identity locally.
# Never commit or send the generated files to anyone.
set -euo pipefail
umask 077

if ! command -v keytool >/dev/null 2>&1; then
  echo "ERROR: Java keytool was not found. Install a JDK (Java 17 or newer)." >&2
  exit 1
fi

ALIAS="authentic-guard-release"
KEYSTORE="authentic-guard-release.jks"
B64_FILE="authentic-guard-release.jks.base64"

if [[ -e "$KEYSTORE" || -e "$B64_FILE" ]]; then
  echo "ERROR: A keystore output already exists. Refusing to overwrite it." >&2
  exit 1
fi

echo "Create a permanent signing key. Keep the password and both output files private."
read -r -s -p "Choose a strong keystore/key password: " STORE_PASS
echo
if [[ ${#STORE_PASS} -lt 12 ]]; then
  echo "ERROR: Use at least 12 characters." >&2
  exit 1
fi
read -r -s -p "Repeat password: " STORE_PASS_CONFIRM
echo
if [[ "$STORE_PASS" != "$STORE_PASS_CONFIRM" ]]; then
  echo "ERROR: Passwords do not match." >&2
  exit 1
fi

export STORE_PASS

keytool -genkeypair -v \
  -keystore "$KEYSTORE" \
  -storetype JKS \
  -alias "$ALIAS" \
  -keyalg RSA -keysize 3072 -sigalg SHA256withRSA \
  -validity 10000 \
  -dname "CN=Authentic Guard Release, OU=Application Signing, O=Authentic Guard, C=YE" \
  -storepass:env STORE_PASS -keypass:env STORE_PASS

if command -v base64 >/dev/null 2>&1; then
  base64 < "$KEYSTORE" | tr -d '\r\n' > "$B64_FILE"
else
  echo "ERROR: base64 utility not found. Keystore was created; encode it locally before configuring CI." >&2
  exit 1
fi
chmod 600 "$KEYSTORE" "$B64_FILE"
unset STORE_PASS STORE_PASS_CONFIRM

echo
echo "Created: $KEYSTORE"
echo "Created: $B64_FILE"
echo "Alias:   $ALIAS"
echo "Store and back up the JKS securely. Do not commit either file."
echo "Add the Base64 file contents and passwords as GitHub Actions secrets."
