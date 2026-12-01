#!/usr/bin/env bash
# Generates local development secrets and certificates for compose.yaml. Nothing here is committed
# (deploy/ is git-ignored) and no secret is printed.
#
#   deploy/secrets/   random passwords, bootstrap administrator password, Ed25519 record-signing key
#   deploy/certs/     development CA, SQL Server certificate (CN/SAN "db"), HTTPS keystore (localhost)
#
# Re-running keeps existing files; pass --force to regenerate everything (the database volume must
# then be recreated: docker compose down -v).
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

FORCE=false
[[ "${1:-}" == "--force" ]] && FORCE=true
SECRETS=deploy/secrets
CERTS=deploy/certs
KID="dev-k1"   # compose.yaml default; rotate by adding a new key and setting INTEGRITY_ACTIVE_KID

if [[ -d "$SECRETS" && "$FORCE" == false ]]; then
  echo "dev-setup: $SECRETS exists; keeping it (use --force to regenerate)"
  exit 0
fi
rm -rf "$SECRETS" "$CERTS"
mkdir -p "$SECRETS/integrity" "$CERTS"

password() { printf 'Dv1!%s' "$(openssl rand -hex 18)"; }
for name in db_sa_password db_migrator_password db_app_password app_tls_keystore_password db_truststore_password; do
  password > "$SECRETS/$name"
done
printf 'Dbsec-%s-%s' "$(openssl rand -hex 6)" "$(openssl rand -hex 6)" > "$SECRETS/bootstrap_admin_password"

# Development CA and certificates.
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=dbsec local development CA" \
  -keyout "$CERTS/ca.key" -out "$CERTS/ca.crt" 2>/dev/null
issue() { # $1 name, $2 subjectAltName
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$CERTS/$1.key" -out "$CERTS/$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n' "$2" > "$CERTS/$1.ext"
  openssl x509 -req -in "$CERTS/$1.csr" -CA "$CERTS/ca.crt" -CAkey "$CERTS/ca.key" -CAcreateserial \
    -days 365 -extfile "$CERTS/$1.ext" -out "$CERTS/$1.crt" 2>/dev/null
  rm -f "$CERTS/$1.csr" "$CERTS/$1.ext"
}
issue db "DNS:db"
issue localhost "DNS:localhost,IP:127.0.0.1"
openssl pkcs12 -export -name app -in "$CERTS/localhost.crt" -inkey "$CERTS/localhost.key" \
  -out "$CERTS/app.p12" -passout "file:$SECRETS/app_tls_keystore_password"
rm -f "$CERTS/localhost.key"
# Truststore with only the development CA, used by the application to validate SQL Server's certificate.
keytool -importcert -noprompt -alias dbsec-dev-ca -file "$CERTS/ca.crt" -keystore "$CERTS/db-truststore.p12" \
  -storetype PKCS12 -storepass:file "$SECRETS/db_truststore_password" >/dev/null

# Ed25519 record-signing key (outside the database).
openssl genpkey -algorithm ed25519 -out "$SECRETS/integrity/$KID.key.pem"
openssl pkey -in "$SECRETS/integrity/$KID.key.pem" -pubout -out "$SECRETS/integrity/$KID.pub.pem"

# Containers run as non-root users that do not own these host files, so files are readable
# inside the 0700 directories; on a shared host keep deploy/ on a private volume.
chmod 700 deploy "$SECRETS" "$CERTS"
# The signing-key directory is bind-mounted into the app container (UID 65532), which must be able
# to list it. Host access stays restricted by the 0700 parents deploy/ and deploy/secrets/.
chmod 755 "$SECRETS/integrity"
find "$SECRETS" "$CERTS" -type f -exec chmod 644 {} +
chmod 600 "$CERTS/ca.key"

echo "dev-setup: done. Administrator user 'admin'; password in $SECRETS/bootstrap_admin_password"
echo "dev-setup: trust $CERTS/ca.crt in your browser or use curl --cacert $CERTS/ca.crt https://localhost:8443/"
