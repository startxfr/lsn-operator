# lsn-operator

STARTX Kubernetes operator for La Suite numérique, written in Go.

- Workspace rules come from `../lsn-startx-context/CLAUDE.md`. This is a STARTX project
  (not a fork) listed in `../lsn-startx-context/repos.tsv` (ADR-0016): same `devel` model
  as the forks, without upstream.
- Branches (context ADR-0019): `devel` is the single working branch, checked out here;
  `main` and `devel` are the only branches on `origin`, and `main` stays the GitHub
  default branch. Never commit on `main`, never push `main` or `devel` by hand; the
  guard hook refuses it. Work goes through the scripts in `../lsn-startx-context/scripts/`,
  with the repository name `operator`:
  1. `git add <paths>` then `lsn-push.sh operator --local -m "docs(adr): ..."`: commit on
     `devel` (Conventional Commits, signed, no sign-off). Stage only your own files, never
     `-a`: several sessions may share this checkout.
  2. `lsn-push.sh operator`: push `devel`, once the user has reviewed it.
  3. `lsn-promote.sh operator`: fast-forward `main` to `devel` and push it.
  A feature branch is optional, for an experiment: `lsn-branch.sh operator <type>/<slug>`,
  kept local, then `lsn-merge.sh operator <type>/<slug>` merges it into `devel` and
  deletes it. `lsn-status.sh operator` and `lsn-sync.sh operator` show and update the state.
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
