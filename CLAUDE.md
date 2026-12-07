# lsn-operator

STARTX Kubernetes operator for La Suite numérique, written in Go.

- Workspace rules come from `../lsn-startx-context/CLAUDE.md`; this project is a
  STARTX project (not a fork): commit on feature branches, push to `origin`.
- English everywhere. Commits: Conventional Commits (`feat(scope): ...`).
- Decisions about this project go in `docs/adr/` (MADR, `ADR-NNNN-kebab-title.md`,
  index in `docs/adr/README.md`); planned work in `docs/wp/`.
- Structure is decided: read `docs/architecture.md` and ADR-0003 to ADR-0010 before
  adding code; the scaffold is `docs/wp/WP-0001-bootstrap-operator-project.md`.
- Commits are signed: always `git commit -S` (`commit.gpgsign` is not set).
