# lsn-operator

STARTX Kubernetes operator for La Suite numérique, written in Go.

- Workspace rules come from `../lsn-startx-context/CLAUDE.md`. This is a STARTX project
  (not a fork) listed in `../lsn-startx-context/repos.tsv` (ADR-0016): same `devel` model
  as the forks, without upstream.
- Branches: `main` and `devel` are the only branches on `origin`. Never commit on them or
  push them by hand; the guard hook refuses it. Work goes through the scripts in
  `../lsn-startx-context/scripts/`, with the repository name `operator`:
  1. `lsn-branch.sh operator <type>/<slug>`: start a feature branch from a synced `devel`.
  2. `lsn-push.sh operator --local -a -m "docs(adr): ..."`: commit (Conventional Commits,
     signed, no sign-off). Feature branches stay local unless they need sharing; drop
     `--local` to push one.
  3. `lsn-merge.sh operator <type>/<slug>`: signed merge into `devel`, push `devel`,
     delete the branch locally and on `origin`.
  4. `lsn-promote.sh operator`: fast-forward `main` to `devel` and push it.
  `lsn-status.sh operator` and `lsn-sync.sh operator` show and update the state.
- Push, merge and promote only when the user asks.
- English everywhere. Commits: Conventional Commits (`feat(scope): ...`), signed with `-S`
  (`commit.gpgsign` is not set; the scripts pass it). A gitleaks pre-commit hook scans every
  commit (lsn-startx-context ADR-0018): never bypass it.
- Decisions about this project go in `docs/adr/` (MADR, `ADR-NNNN-kebab-title.md`,
  index in `docs/adr/README.md`); planned work in `docs/wp/`. Changes to lsn-startx-context
  (pointer ADR-0007, cross-repo rules, WP-0010 roadmap) are proposed to the coordinating
  session, not committed from here.
- Structure is decided: read `docs/architecture.md` and ADR-0003 to ADR-0011 before
  adding code; the scaffold is `docs/wp/WP-0001-bootstrap-operator-project.md`, and each
  WP's `Target:` line gives its release in the roadmap.
- Images, bundle, catalog and suite releases go to `quay.io/startx_lsn` (underscore). CI
  uses the repository variables `QUAY_USERNAME`, `QUAY_NAMESPACE` and the secret
  `QUAY_PASSWORD`; never read or handle the token.
