#!/usr/bin/env bash
# Tests hack/check-e2e-fixtures.sh on small trees: a good one passes, and each way of bringing Docker Hub back, of leaving a reference unpinned or
# of breaking the list fails. A failing case must exit with 1 (not a crash) and say the expected reason. Offline.
# Usage: hack/check-e2e-fixtures-test.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
check="$root/hack/check-e2e-fixtures.sh"
curl="$(awk -F'\t' '$1 == "curl" {print $3}' "$root/hack/e2e-fixtures.tsv")"
[ -n "$curl" ] || { echo "FAIL the list has no row named curl: this test needs it" >&2; exit 2; }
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
# expect <pass | fail:reason substring> <description> <tree>
expect() {
  local want=$1 desc=$2 d=$3 rc=0
  CHECK_ROOT="$d" "$check" >/dev/null 2>"$tmp/err" || rc=$?
  case "$want" in
    pass) [ "$rc" = 0 ] && { echo "ok   $desc"; return; } ;;
    fail:*) if [ "$rc" = 1 ] && grep -qF -- "${want#fail:}" "$tmp/err"; then echo "ok   $desc"; return; fi ;;
  esac
  echo "FAIL $desc: wanted $want, got exit $rc"; cat "$tmp/err"; failed=1
}
# mutate_list <tree> <sed expression>: change the list of a tree
mutate_list() { sed -i "$2" "$1/hack/e2e-fixtures.tsv"; }

d=$(tree good);        expect pass "a clean tree passes" "$d"
d=$(tree hub);         echo 'x: docker.io/curlimages/curl:8.23.0' >> "$d/test/b.yaml";                          expect "fail:b.yaml:1: docker.io/curlimages/curl: a docker.io image" "a docker.io reference fails, with its line" "$d"
d=$(tree hub-case);    echo 'x: Docker.IO/curlimages/curl:8.23.0' >> "$d/test/b.yaml";                          expect "fail:a docker.io image" "a docker.io reference in capitals fails" "$d"
d=$(tree hub-hack);    echo 'docker pull docker.io/library/registry:3' > "$d/hack/run.sh";                    expect "fail:hack/run.sh:1" "a docker.io reference in hack/ fails" "$d"
d=$(tree hub-latin1);  printf 'caf\xe9 docker.io/curlimages/curl\n' > "$d/test/c.txt";                          expect "fail:test/c.txt:1" "a file that is not UTF-8 is still read" "$d"
d=$(tree binary);      printf 'docker.io/x\0\1\2' > "$d/test/bin.dat";                                           expect pass "a file with a NUL byte is a binary and is skipped" "$d"
d=$(tree tag-only);    printf '  other: %s\n' "$curl_base" >> "$d/test/job.yaml";                               expect "fail:test/job.yaml:3" "a second reference by tag alone, in a pinned file, fails, with its line" "$d"
d=$(tree wrong-sum);   printf '  other: %s@%s\n' "$curl_base" "$bad_digest" >> "$d/test/job.yaml";               expect "fail:every reference carries the digest" "a wrong digest next to the right one fails" "$d"
d=$(tree go-wrong);    printf 'const proxyImage = "%s" +\n\t"@%s"\n' "$curl_base" "$bad_digest" >> "$d/test/a_test.go"; expect "fail:test/a_test.go:5" "a wrong digest on a continued Go line fails, at the line it starts" "$d"
d=$(tree wrong-tag);   printf '  other: quay.io/startx_lsn/e2e/curl:9.9.9@%s\n' "$curl_digest" >> "$d/test/job.yaml"; expect "fail:not in hack/e2e-fixtures.tsv" "a tag that the list does not carry fails" "$d"
d=$(tree unlisted);    printf '  other: quay.io/startx_lsn/e2e/other:1@%s\n' "$curl_digest" >> "$d/test/job.yaml"; expect "fail:not in hack/e2e-fixtures.tsv" "an unlisted mirror image fails" "$d"
d=$(tree none);        rm "$d/test/job.yaml" "$d/test/a_test.go";                                              expect "fail:the checker looks at nothing" "no mirror reference at all fails" "$d"

# an image with no registry host: Docker Hub is the implicit default
d=$(tree i-yaml);      printf '  image: curlimages/curl:8.23.0\n' >> "$d/test/job.yaml";                        expect "fail:no registry host" "a YAML image with no host fails" "$d"
d=$(tree i-one);       printf '  image: registry:3\n' >> "$d/.github/w.yml";                                    expect "fail:no registry host" "a one-word image fails" "$d"
d=$(tree i-flow);      printf 'c: {name: x, image: curlimages/curl:8}\n' >> "$d/test/f.yaml";                 expect "fail:test/f.yaml:1: curlimages/curl:8: no registry host" "a flow-style YAML image fails" "$d"
d=$(tree i-const);     printf 'const proxyImage = "nginxinc/nginx-unprivileged:1.29"\n' >> "$d/test/a_test.go"; expect "fail:no registry host" "a Go ...Image constant fails" "$d"
d=$(tree i-var);       printf 'func f() { curlImage := "curlimages/curl:8" }\n' >> "$d/test/a_test.go";        expect "fail:no registry host" "a Go ...Image := variable fails" "$d"
d=$(tree i-field);     printf 'var p = Container{Image: "curlimages/curl:8"}\n' >> "$d/test/a_test.go";        expect "fail:no registry host" "a Go Image: field fails" "$d"
d=$(tree i-flag-go);   printf 'var a = []string{"--image=curlimages/curl:8", "--command"}\n' >> "$d/test/a_test.go"; expect "fail:no registry host" "--image=... in a Go literal fails" "$d"
d=$(tree i-flag-run);  printf 'jobs:\n  x:\n    steps:\n      - run: kubectl run c --image=curlimages/curl:8 -- sleep 1\n' > "$d/.github/w.yml"; expect "fail:.github/w.yml:4" "--image=... in a workflow run line fails" "$d"
d=$(tree i-docker);    printf 'skopeo copy docker://curlimages/curl:8 dir:/tmp/x\n' > "$d/hack/c.sh";         expect "fail:hack/c.sh:1" "docker://... with no host fails" "$d"
d=$(tree i-flag-ok);   printf 'var a = []string{"--image=" + curlImage}\n' >> "$d/test/a_test.go";              expect pass "--image= followed by a Go variable is not a literal image" "$d"
d=$(tree other-host);  printf '  image: ghcr.io/cloudnative-pg/cloudnative-pg:1.30.2\n' >> "$d/test/job.yaml";    expect pass "an image of another registry is not this checker's business" "$d"
d=$(tree variable);    printf '  image: %%s\n  image: ${REGISTRY}/x:ci\n' >> "$d/test/job.yaml";               expect pass "a format verb or a variable is skipped" "$d"

# the list itself
d=$(tree l-mirror);    mutate_list "$d" 's#quay.io/startx_lsn/e2e/curl:8.23.0#quay.io/elsewhere/curl:8.23.0#';  expect "fail:a mirror is quay.io/startx_lsn/e2e" "a mirror outside the organization fails" "$d"
d=$(tree l-short);     mutate_list "$d" "s#\(quay.io/startx_lsn/e2e/curl:8.23.0@sha256:\)[0-9a-f]*#\1abc#";     expect "fail:<64 hex>" "a short digest in the list fails" "$d"
d=$(tree l-differ);    mutate_list "$d" "/^curl\t/s#\(quay.io.*@sha256:\)3fb7#\1aaaa#";                         expect "fail:the source and the mirror carry different digests" "a source and a mirror with two digests fail" "$d"
d=$(tree l-twice);     grep -P '^curl\t' "$d/hack/e2e-fixtures.tsv" > "$tmp/dup" && cat "$tmp/dup" >> "$d/hack/e2e-fixtures.tsv";             expect "fail:listed twice" "a name and a mirror listed twice fail" "$d"
d=$(tree l-empty);     printf '# nothing\n' > "$d/hack/e2e-fixtures.tsv";                                      expect "fail:the list is empty" "an empty list fails" "$d"
d=$(tree l-missing);   rm "$d/hack/e2e-fixtures.tsv";                                                          expect "fail:the list of the fixture images is missing" "a missing list fails" "$d"
exit $failed
