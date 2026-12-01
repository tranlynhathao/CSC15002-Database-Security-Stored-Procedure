#!/usr/bin/env bash
# SQL Server ledger digests, stored OUTSIDE the database container.
#
#   scripts/ledger-digest.sh generate   # append the current database digest to deploy/ledger-digests/digests.jsonl
#   scripts/ledger-digest.sh verify     # verify the live database against every stored digest
#
# Why: append-only and updatable ledger tables make row changes tamper-evident only relative to a
# digest kept where the database administrator cannot change it. Verification fails if the
# database was modified below the SQL layer or restored to a state older than a stored digest
# (demonstrated: Msg 37368/37392 on a restored copy, docs/security/SECURITY_TEST_RESULTS.md).
#
# Trust boundary in this demo: the host directory deploy/ledger-digests is not mounted into the
# database container. In production, ship digests to storage the DBA cannot modify (for example
# immutable object storage) and run "generate" on a schedule.
set -euo pipefail
cd "$(dirname "$0")/.."
STORE=deploy/ledger-digests
mkdir -p "$STORE" && chmod 700 "$STORE"

# Runs sqlcmd as dbsec_migrator (db_owner of QLSVNhom; not sysadmin) inside a short-lived container on
# the internal network, validating the server certificate against the development CA.
sqlcmd() { # SQL text on stdin, so digest JSON never passes through shell quoting
  { printf 'SET NOCOUNT ON;\n'; cat; printf '\nGO\n'; } | docker compose run --rm -T --no-deps --entrypoint /bin/bash db-migrate -c \
    'install -m 0644 /run/secrets/db_ca /usr/local/share/ca-certificates/dbsec-dev-ca.crt && update-ca-certificates >/dev/null 2>&1 && \
     SQLCMDPASSWORD="$(cat /run/secrets/db_migrator_password)" exec /opt/mssql-tools18/bin/sqlcmd -S db -U dbsec_migrator -N -d QLSVNhom -y 0 -b' \
    2>&1 | tr -d '\r' | grep -vE '^$|^ ?Container |^rehash: '
}

case "${1:-}" in
  generate)
    digest="$(echo "EXEC sys.sp_generate_database_ledger_digest;" | sqlcmd | grep -o '{.*}')"
    [[ -n "$digest" ]] || { echo "ledger-digest: no digest returned" >&2; exit 1; }
    printf '%s\n' "$digest" >> "$STORE/digests.jsonl"
    echo "ledger-digest: stored block $(printf '%s' "$digest" | jq -r .block_id) at $(printf '%s' "$digest" | jq -r .digest_time)"
    ;;
  verify)
    [[ -s "$STORE/digests.jsonl" ]] || { echo "ledger-digest: no stored digests" >&2; exit 1; }
    array="$(jq -cs . "$STORE/digests.jsonl")"
    printf "EXEC sys.sp_verify_database_ledger N'%s';" "${array//\'/\'\'}" | sqlcmd
    ;;
  *)
    echo "usage: $0 generate|verify" >&2
    exit 2
    ;;
esac
