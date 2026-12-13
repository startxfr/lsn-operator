#!/usr/bin/env bash
# Tests hack/check-e2e-fixtures.sh on small trees: a good one passes, and each way of bringing Docker Hub back, or of leaving a reference
# unpinned, fails. Offline. Usage: hack/check-e2e-fixtures-test.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
check="$root/hack/check-e2e-fixtures.sh"
curl="$(awk -F'\t' '$1 == "curl" {print $3}' "$root/hack/e2e-fixtures.tsv")"
curl_base="${curl%@*}"; curl_digest="${curl##*@}"
bad_digest="sha256:$(printf '0%.0s' $(seq 64))"
failed=0

# tree <name>: a clean tree with the list, one pinned YAML reference, one Go constant continued on the next line
tree() {
  local d="$tmp/$1"; mkdir -p "$d/hack" "$d/test" "$d/.github"
  cp "$root/hack/e2e-fixtures.tsv" "$d/hack/"
  printf 'spec:\n  image: %s\n' "$curl" > "$d/test/job.yaml"
  printf 'package e2e\n\nconst curlImage = "%s" +\n\t"@%s"\n' "$curl_base" "$curl_digest" > "$d/test/a_test.go"
  echo "$d"
}
# expect <pass|fail> <description> <tree>
expect() {
  local want=$1 desc=$2 d=$3 got=pass
  CHECK_ROOT="$d" "$check" >/dev/null 2>"$tmp/err" || got=fail
  if [ "$got" = "$want" ]; then echo "ok   $desc"; else echo "FAIL $desc: wanted $want, got $got"; cat "$tmp/err"; failed=1; fi
}

d=$(tree good);       expect pass "a clean tree passes" "$d"
d=$(tree hub);        echo 'x: docker.io/curlimages/curl:8.23.0' >> "$d/test/b.yaml";                          expect fail "a docker.io reference fails" "$d"
d=$(tree hub-hack);   echo 'docker pull docker.io/library/registry:3' > "$d/hack/run.sh";                    expect fail "a docker.io reference in hack/ fails" "$d"
d=$(tree tag-only);   printf '  other: %s\n' "$curl_base" >> "$d/test/job.yaml";                              expect fail "a second reference by tag alone, in a pinned file, fails" "$d"
d=$(tree wrong-sum);  printf '  other: %s@%s\n' "$curl_base" "$bad_digest" >> "$d/test/job.yaml";              expect fail "a wrong digest next to the right one fails" "$d"
d=$(tree wrong-tag);  printf '  other: quay.io/startx_lsn/e2e/curl:9.9.9@%s\n' "$curl_digest" >> "$d/test/job.yaml"; expect fail "a tag that the list does not carry fails" "$d"
d=$(tree unlisted);   printf '  other: quay.io/startx_lsn/e2e/other:1@%s\n' "$curl_digest" >> "$d/test/job.yaml"; expect fail "an unlisted mirror image fails" "$d"
d=$(tree implicit);   printf '  image: curlimages/curl:8.23.0\n' >> "$d/test/job.yaml";                       expect fail "an image with no registry host (implicit Docker Hub) fails" "$d"
d=$(tree implicit1);  printf '  image: registry:3\n' >> "$d/.github/w.yml";                                     expect fail "a one-word image (implicit Docker Hub) fails" "$d"
d=$(tree implicit-go);printf 'const proxyImage = "nginxinc/nginx-unprivileged:1.29"\n' >> "$d/test/a_test.go"; expect fail "a Go image constant with no registry host fails" "$d"
d=$(tree other-host); printf '  image: ghcr.io/cloudnative-pg/cloudnative-pg:1.30.2\n' >> "$d/test/job.yaml";    expect pass "an image of another registry is not this checker's business" "$d"
d=$(tree variable);   printf '  image: %%s\n  image: ${REGISTRY}/x:ci\n' >> "$d/test/job.yaml";               expect pass "a format verb or a variable is skipped" "$d"
exit $failed
