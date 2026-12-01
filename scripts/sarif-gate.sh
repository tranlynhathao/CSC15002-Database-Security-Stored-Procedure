#!/usr/bin/env bash
# Fails when a SARIF file contains a result with security-severity >= 7.0 (or level "error") that is
# not listed in the reviewed exceptions file. Exceptions match on rule id and file path and carry a
# reason, a reviewer and an expiry date; expired exceptions no longer apply.
#   scripts/sarif-gate.sh results.sarif .github/codeql/exceptions.json
set -euo pipefail
sarif="$1"
exceptions="${2:-.github/codeql/exceptions.json}"
today="$(date -u +%F)"

report="$(jq -r --slurpfile ex "$exceptions" --arg today "$today" '
  # security-severity per rule, from the driver and from query-pack extensions
  ([.runs[].tool.driver.rules[]?, .runs[].tool.extensions[]?.rules[]?]
     | map({key: .id, value: ((.properties["security-severity"] // "0") | tonumber)}) | from_entries) as $sev
  | [.runs[].results[]
      | {rule: .ruleId, level: (.level // "warning"),
         file: .locations[0].physicalLocation.artifactLocation.uri,
         line: .locations[0].physicalLocation.region.startLine}
      | .severity = ($sev[.rule] // 0)
      | select(.severity >= 7.0 or .level == "error")
      | . as $r
      | .excepted = ([$ex[0][] | select(.rule == $r.rule and .file == $r.file and .expires >= $today)] | length > 0)]
  | (.[] | "\(if .excepted then "EXCEPTED" else "BLOCKING" end) \(.severity) \(.rule) \(.file):\(.line)"),
    "blocking=\([.[] | select(.excepted | not)] | length)"
' "$sarif")"
printf '%s\n' "$report"
[[ "$(printf '%s\n' "$report" | tail -1)" == "blocking=0" ]]
