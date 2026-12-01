#!/usr/bin/env bash
# Prepares a codespace for the demo: tools used by security/demo/demo.sh and fresh local secrets.
set -euo pipefail
cd "$(dirname "$0")/.."

sudo apt-get update -qq
sudo apt-get install -y -qq jq xxd >/dev/null

# gitleaks, pinned and checksum-verified (used by demo step 10).
GITLEAKS_VERSION=8.30.1
GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
tmp="$(mktemp -d)"
curl -fsSL -o "$tmp/gitleaks.tar.gz" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
echo "${GITLEAKS_SHA256}  $tmp/gitleaks.tar.gz" | sha256sum -c - >/dev/null
sudo tar -xzf "$tmp/gitleaks.tar.gz" -C /usr/local/bin gitleaks
rm -rf "$tmp"

# Random secrets, development CA, certificates and signing key for this codespace only (git-ignored).
scripts/dev-setup.sh

cat <<'MSG'

dbsec: ready. Next steps (see docs/security/CODESPACES.md):
  docker compose up -d --build     # first start takes a few minutes
  security/demo/demo.sh            # optional: the ten demonstrations
Then open the forwarded port 8443 ("Ports" tab). Sign in as "admin";
the password is in deploy/secrets/bootstrap_admin_password.
MSG
