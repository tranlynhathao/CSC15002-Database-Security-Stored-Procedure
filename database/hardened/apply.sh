#!/usr/bin/env bash
# Applies the hardened database scripts with the identity each one requires.
#
#   00 bootstrap + 40 SQL Server Audit  -> sysadmin (SA)
#   10 schema, 20 procedures, 30 grants, 90 reference data -> dbsec_migrator
#
# Secrets are read from files (Docker secrets or a local, git-ignored directory) and passed to
# sqlcmd through the environment, never on the command line.
#
# Environment:
#   SQLSERVER                 host,port            (default: db,1433)
#   SA_PASSWORD_FILE          sysadmin password file
#   MIGRATOR_PASSWORD_FILE    dbsec_migrator password file
#   APP_PASSWORD_FILE         dbsec_app password file
#   AUDIT_PATH                server-side directory for SQL Server Audit files (default /var/opt/mssql/audit/)
#   SQLCMD                    sqlcmd binary (default /opt/mssql-tools18/bin/sqlcmd)
#   SQLCMD_TLS_ARGS           TLS arguments for sqlcmd (default "-N -C": encrypt, trust the dev certificate)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SQLSERVER="${SQLSERVER:-db,1433}"
SQLCMD="${SQLCMD:-/opt/mssql-tools18/bin/sqlcmd}"
AUDIT_PATH="${AUDIT_PATH:-/var/opt/mssql/audit/}"
read -r -a TLS_ARGS <<< "${SQLCMD_TLS_ARGS:--N -C}"

for f in SA_PASSWORD_FILE MIGRATOR_PASSWORD_FILE APP_PASSWORD_FILE; do
  [[ -r "${!f:-}" ]] || { echo "apply.sh: $f must point to a readable file" >&2; exit 2; }
done

run() { # $1 user, $2 password file, $3 script, then extra sqlcmd args
  local user="$1" pwfile="$2" script="$3"; shift 3
  echo "apply.sh: $(basename "$script") as $user"
  SQLCMDPASSWORD="$(cat "$pwfile")" "$SQLCMD" -S "$SQLSERVER" -U "$user" "${TLS_ARGS[@]}" -b -I \
    -i "$script" "$@"
}

# sqlcmd scripting variables for the bootstrap are taken from the environment, not argv.
export MIGRATOR_PASSWORD APP_PASSWORD
MIGRATOR_PASSWORD="$(cat "$MIGRATOR_PASSWORD_FILE")"
APP_PASSWORD="$(cat "$APP_PASSWORD_FILE")"
run sa "$SA_PASSWORD_FILE" "$HERE/00_bootstrap_server.sql"
unset MIGRATOR_PASSWORD APP_PASSWORD

run dbsec_migrator "$MIGRATOR_PASSWORD_FILE" "$HERE/10_schema.sql" -d QLSVNhom
run dbsec_migrator "$MIGRATOR_PASSWORD_FILE" "$HERE/20_procedures.sql" -d QLSVNhom
run dbsec_migrator "$MIGRATOR_PASSWORD_FILE" "$HERE/30_permissions.sql" -d QLSVNhom
run dbsec_migrator "$MIGRATOR_PASSWORD_FILE" "$HERE/90_seed_reference.sql" -d QLSVNhom

export AUDIT_PATH
run sa "$SA_PASSWORD_FILE" "$HERE/40_sql_server_audit.sql"
echo "apply.sh: done"
