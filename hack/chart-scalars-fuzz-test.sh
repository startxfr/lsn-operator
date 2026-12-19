#!/usr/bin/env bash
# Tests hack/chart-scalars-fuzz.py on three small charts: one that writes a value as raw YAML (it must be found, by a newline and by a
# quote), one whose only raw value sits behind a feature that values.yaml leaves off (found with --base, missed without), and one that
# types its scalars (it passes, its pass-through is listed). Offline. Skips, with a message, when helm or PyYAML is missing.
# Usage: hack/chart-scalars-fuzz-test.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tool="$root/hack/chart-scalars-fuzz.py"
command -v helm >/dev/null || { echo "SKIP helm is not installed"; exit 0; }
python3 -I -c 'import yaml' 2>/dev/null || { echo "SKIP python3 has no PyYAML"; exit 0; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
failed=0

# chart <name> <values.yaml content> <template content>
chart() {
  local d="$tmp/$1"; mkdir -p "$d/templates"
  printf 'apiVersion: v2\nname: %s\nversion: 0.1.0\n' "$1" > "$d/Chart.yaml"
  printf '%s\n' "$2" > "$d/values.yaml"
  printf '%s\n' "$3" > "$d/templates/cm.yaml"
}
# expect <description> <exit code> <text that stdout must hold, or empty> <text that stdout must not hold, or empty> <args...>
expect() {
  local desc=$1 want=$2 has=$3 hasnt=$4; shift 4
  local rc=0; python3 -I "$tool" "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
  if [ "$rc" != "$want" ]; then echo "FAIL $desc: exit $rc, wanted $want"; cat "$tmp/out" "$tmp/err"; failed=1; return; fi
  if [ -n "$has" ] && ! grep -qF -- "$has" "$tmp/out"; then echo "FAIL $desc: the output has no '$has'"; cat "$tmp/out"; failed=1; return; fi
  if [ -n "$hasnt" ] && grep -qF -- "$hasnt" "$tmp/out"; then echo "FAIL $desc: the output has '$hasnt'"; cat "$tmp/out"; failed=1; return; fi
  echo "ok   $desc"
}

chart raw 'name: web
replicas: 1' 'apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Values.name }}
data:
  replicas: {{ .Values.replicas }}'
expect "a value written as raw YAML is found" 1 "INJECTION" "" "$tmp/raw" --check
expect "... under its path" 1 "name" "" "$tmp/raw" --check

chart feature 'name: web
feature:
  enabled: false
  port: 80' 'apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Values.name | quote }}
{{- if .Values.feature.enabled }}
data:
  port: {{ .Values.feature.port }}
{{- end }}'
printf 'feature:\n  enabled: true\n' > "$tmp/on.yaml"
expect "a value behind a feature that is off is not seen" 0 "" "INJECTION" "$tmp/feature" --check
expect "... and is found when --base turns the feature on" 1 "feature.port" "" "$tmp/feature" --base "$tmp/on.yaml" --check

chart typed 'name: web
replicas: 1
labels: {}' 'apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Values.name | quote }}
  labels:
    {{- toYaml .Values.labels | nindent 4 }}
data:
  replicas: {{ if regexMatch "^[0-9]+$" (toString .Values.replicas) }}{{ .Values.replicas }}{{ else }}{{ fail "replicas is a number" }}{{ end }}'
expect "a chart that types its scalars passes" 0 "REFUSED" "INJECTION" "$tmp/typed" --check
expect "... and its pass-through is listed" 0 "" "" "$tmp/typed" --passthrough-out "$tmp/pass.txt"
if grep -qx labels "$tmp/pass.txt"; then echo "ok   ... as labels"; else echo "FAIL the pass-through list has no 'labels'"; cat "$tmp/pass.txt"; failed=1; fi

chart jsonmap 'name: web
params: {}' 'apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Values.name | quote }}
data:
  params: {{ .Values.params | toJson | quote }}'
expect "a map copied into a JSON string is a pass-through too" 0 "" "INJECTION" "$tmp/jsonmap" --check --passthrough-out "$tmp/pass2.txt"
if grep -qx params "$tmp/pass2.txt"; then echo "ok   ... as params"; else echo "FAIL the pass-through list has no 'params'"; cat "$tmp/pass2.txt"; failed=1; fi

chart keys 'name: web
sizes: {}
mounts: []' 'apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Values.name | quote }}
data:
  {{- range $k, $v := .Values.sizes }}
  {{ $k }}: {{ $v | quote }}
  {{- end }}
  {{- range .Values.mounts }}
  mount: {{ .path }}
  {{- end }}'
expect "the keys and the items of a loop are not tried without --keys" 0 "" "KEYITEM" "$tmp/keys" --check
expect "a map key written as raw YAML is found with --keys" 1 "sizes[key]" "" "$tmp/keys" --keys --check
expect "... and so is a field of a list item" 1 "mounts[item.path]" "" "$tmp/keys" --keys --check
chart keys-ok 'name: web
sizes: {}
mounts: []' 'apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Values.name | quote }}
data:
  {{- range $k, $v := .Values.sizes }}
  {{ $k | quote }}: {{ $v | quote }}
  {{- end }}
  {{- range .Values.mounts }}
  mount: {{ .path | quote }}
  {{- end }}'
expect "keys and items that the chart quotes pass" 0 "" "KEYITEM-INJECTION" "$tmp/keys-ok" --keys --check

exit $failed
