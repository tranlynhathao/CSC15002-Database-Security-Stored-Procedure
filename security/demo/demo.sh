#!/usr/bin/env bash
# Demonstrates the hardened controls against the local compose deployment (synthetic data only).
#   scripts/dev-setup.sh && docker compose up -d --build && security/demo/demo.sh
# Each section prints the request made and the actual response. Nothing here uses real data.
set -euo pipefail
cd "$(dirname "$0")/../.."
BASE=https://localhost:8443
CA=deploy/certs/ca.crt
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
LC() { node security/repro/baseline/lab_crypto.mjs "$@"; }
section() { printf '\n===== %s =====\n' "$1"; }

# --- an HTTP client with a cookie jar and the CSRF header, like the browser ---
xsrf() { awk '$6=="XSRF-TOKEN"{v=$7} END{print v}' "$1" 2>/dev/null; }
req() { # jar method path [json]
  local jar=$1 method=$2 path=$3 body=${4:-}
  [[ -s "$jar" ]] || curl -s --cacert "$CA" -c "$jar" -o /dev/null "$BASE/login.html"
  curl -s --cacert "$CA" -b "$jar" -c "$jar" -X "$method" -H "X-XSRF-TOKEN: $(xsrf "$jar")" \
    -H 'Content-Type: application/json' ${body:+-d "$body"} -w '\nHTTP %{http_code}\n' "$BASE$path"
}
login() { req "$1" POST /api/auth/login "$(jq -nc --arg u "$2" --arg p "$3" '{tendn:$u,password:$p}')"; }

# --- SQL Server access through the migration container on the internal network (TLS validated) ---
sql() { # user, query
  local pw_file
  case "$1" in sa) pw_file=db_sa_password ;; dbsec_app) pw_file=db_app_password ;; *) return 2 ;; esac
  docker compose run --rm -T --no-deps --entrypoint /bin/bash db-migrate -c \
    "install -m 0644 /run/secrets/db_ca /usr/local/share/ca-certificates/dbsec-dev-ca.crt && update-ca-certificates >/dev/null && \
     SQLCMDPASSWORD=\"\$(cat /run/secrets/$pw_file)\" /opt/mssql-tools18/bin/sqlcmd -S db -U $1 -N -d QLSVNhom -h -1 -W -Q \"SET NOCOUNT ON; $2\"" 2>&1 | grep -vE '^$|^ ?Container |^rehash: ' || true
}

ADMIN_PW="$(cat deploy/secrets/bootstrap_admin_password)"
login "$WORK/admin" admin "$ADMIN_PW" >/dev/null

section "Setup: administrator creates two synthetic staff accounts"
SUF=$RANDOM
for who in A B; do
  pw="demo-staff-password-$who-$SUF"
  printf '%s' "$pw" > "$WORK/pw$who"
  req "$WORK/admin" POST /api/employees "$(jq -nc --arg m "NVD$who$SUF" --arg u "demo$who$SUF" --arg p "$pw" \
    '{manv:$m,hoten:"Synthetic staff",email:"demo@example.test",tendn:$u,role:"STAFF",initialPassword:$p}')" | head -1 | jq -c '{success,message}'
  login "$WORK/staff$who" "demo$who$SUF" "$pw" >/dev/null
  LC keygen "$WORK/key$who"
  req "$WORK/staff$who" PUT /api/employees/me/public-key "$(jq -nc --arg k "$(cat "$WORK/key$who/public.pem")" '{publicKeyPem:$k}')" | head -1 | jq -c '{success,integrity:.data.integrity}'
done
MALOP="LD$SUF"; MASV="SVD$SUF"
req "$WORK/staffA" POST /api/classes "{\"malop\":\"$MALOP\",\"tenlop\":\"Demo class\"}" | head -1 | jq -c '{success}'
req "$WORK/staffA" POST "/api/classes/$MALOP/students" "{\"masv\":\"$MASV\",\"hoten\":\"Demo Student\",\"malop\":\"$MALOP\",\"tendn\":\"demostudent$SUF\",\"password\":\"student passphrase 2026\"}" | head -1 | jq -c '{success}'
CT=$(LC encrypt "$WORK/keyA/public.pem" "{\"masv\":\"$MASV\",\"mahp\":\"HP001\",\"manv\":\"NVDA$SUF\",\"diemthi\":\"6.5\"}")
req "$WORK/staffA" PUT /api/grades "$(jq -nc --arg m "$MASV" --arg c "$CT" '{masv:$m,mahp:"HP001",diemthiEncrypted:$c}')" | head -1 | jq -c '{success,integrity:.data.integrity,version:.data.version}'

section "1-2. Staff B tries privileged and cross-owner actions: rejected"
echo "B creates an ADMIN account:"; req "$WORK/staffB" POST /api/employees '{"manv":"NVX1","hoten":"x","email":"x@example.test","tendn":"x1","role":"ADMIN","initialPassword":"attacker chosen pw"}' | tail -1
echo "B lists the employee directory:"; req "$WORK/staffB" GET /api/employees | tail -1
echo "B reads A's student grades:"; req "$WORK/staffB" GET "/api/grades?masv=$MASV" | tr '\n' ' '; echo
echo "Same action straight at the database as the runtime principal (application bypassed):"
sql dbsec_app "EXEC dbo.USP_EMP_CREATE 'NVDB$SUF', 'NVX2', N'x', 'x@example.test', N'x2', 'ADMIN', '\$argon2id\$v=19\$m=19456,t=2,p=1\$AAAAAAAAAAAAAAAAAAAAAA\$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'demo'"

section "3. The runtime principal cannot read tables directly"
sql dbsec_app "SELECT TOP 1 MANV, PASSWORD_HASH FROM dbo.NHANVIEN"

section "4. An approved stored procedure succeeds for the same principal"
sql dbsec_app "EXEC dbo.USP_COURSE_LIST"

section "5. A DBA rewrites the grade with a ciphertext made from the public key: verification fails"
FORGED=$(LC encrypt "$WORK/keyA/public.pem" "{\"masv\":\"$MASV\",\"mahp\":\"HP001\",\"manv\":\"NVDA$SUF\",\"diemthi\":\"10\"}")
sql sa "UPDATE dbo.BANGDIEM SET DIEMTHI = 0x$(printf '%s' "$FORGED" | base64 -d | xxd -p | tr -d '\n') WHERE MASV = N'$MASV' AND MAHP = 'HP001'; SELECT @@ROWCOUNT AS rows_changed"
req "$WORK/staffA" GET "/api/grades?masv=$MASV" | head -1 | jq -c '.data[] | {mahp,integrity,diemthiEncrypted,version}'

section "6. Repeated failed sign-ins are throttled (correct password included)"
for i in 1 2 3 4 5; do printf '%s ' "$(login "$WORK/t$i" "demoB$SUF" "wrong-$i" | tail -1)"; done; echo
echo "now the CORRECT password:"; login "$WORK/t6" "demoB$SUF" "$(cat "$WORK/pwB")" | tr '\n' ' '; echo

section "7. Unknown user and wrong password: identical generic responses"
login "$WORK/g1" "nobody$SUF" "whatever-password" | tr '\n' ' '; echo
login "$WORK/g2" "demoA$SUF" "wrong-password-value" | tr '\n' ' '; echo

section "8. Database diagnostics are not available"
echo "anonymous:"; curl -s --cacert "$CA" -o /dev/null -w 'HTTP %{http_code}\n' "$BASE/api/db-check"
echo "administrator:"; req "$WORK/admin" GET /api/db-check | tail -1
echo "health (anonymous):"; curl -s --cacert "$CA" "$BASE/api/health"; echo

section "9. Audit trail (append-only ledger table), newest first"
req "$WORK/admin" GET "/api/audit?top=12" | head -1 | jq -r '.data[] | "\(.eventTime) \(.actor // "-") \(.action) \(.targetId // "") \(.outcome) \(.detail // "")"'
echo "A DBA tries to erase it:"; sql sa "DELETE FROM dbo.AUDIT_LOG"

section "10. Secret scanning self-test: the seeded synthetic fixture must be detected"
cp -r src/test/resources/gitleaks-fixtures "$WORK/fixture"
set +e
gitleaks dir "$WORK/fixture" --config .gitleaks.toml --redact --no-banner -v 2>&1 | grep -E "RuleID|leaks found" | sed 's/\x1b\[[0-9;]*m//g'
echo "gitleaks exit=${PIPESTATUS[0]} (1 = leaks found, which is the expected result for the fixture)"
set -e
