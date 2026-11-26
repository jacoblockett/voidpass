# AGENTS.md

## Project Summary

**VoidPass** (`vp`) is a cross-platform, semi-stateless CLI password manager written in Go.

- **Core model:** Derives passwords deterministically from a master password and normalized site address without ever storing derived passwords on disk.
- **Opt-in local state:** Stores obfuscated per-site recipes (rotation salts, named ruleset bindings, and fixed-size encrypted envelopes for expiration intervals, notes, 2FA recovery codes, and TOTP seeds) using Argon2id, HKDF-SHA256, XChaCha20-Poly1305, blind indexing, and chaff rows.
- **Rulesets:** Named, reusable constraint profiles (length bounds, charsets, per-char repetition caps, at-least/at-most constraints) inspired by the archived Imcrypt project and bound to sites by reference.
- **UX:** Charmbracelet `huh` interactive prompts take over whenever a required CLI argument is omitted or bare `vp` is invoked.
- **Local reference boundary:** If `imcrypt/` exists locally, treat it as read-only reference material. It is intentionally not in `.gitignore`, but must never be modified, staged, committed, or pushed.

## Knowledge Graph (`.agk`)

Persistent project knowledge for agents lives in `.agk/graph.json`, managed by the Go traversal CLI in `.agk/main.go`. Run it from the repository root with `go -C .agk run . <command> [args]` (no external dependencies; `go run .agk/main.go <command>` also works from the repo root).

### Common Commands

```bash
# List all knowledge nodes
go -C .agk run . list

# List all indexed keywords with counts
go -C .agk run . keywords

# Query by one or more keywords (add -depth N to traverse connected nodes)
go -C .agk run . query crypto argon2id
go -C .agk run . query ruleset -depth 1

# Traverse graph edges starting from a node ID or keyword
go -C .agk run . traverse crypto-hierarchy -depth 2
go -C .agk run . traverse chaff -depth 2

# Read a single node and its incoming/outgoing links
go -C .agk run . get storage-obfuscation

# Add a new knowledge node (optional -refs and -links "rel:target,...")
go -C .agk run . add \
  -id my-topic \
  -title "Short Title" \
  -body "Concise technical facts." \
  -kw "keyword1,keyword2" \
  -refs "docs/security-and-storage.md" \
  -links "uses:crypto-hierarchy"

# Update an existing node
go -C .agk run . update my-topic -body "Updated facts." -add-kw "keyword3"
go -C .agk run . update my-topic -rm-kw "keyword1"

# Link or unlink nodes
go -C .agk run . link my-topic depends_on ruleset-engine
go -C .agk run . unlink my-topic depends_on ruleset-engine

# Delete a node (also removes incident edges)
go -C .agk run . delete my-topic
```

### Flags & Agent Guidelines

- Pass `-json` before the subcommand for machine-readable output (e.g., `go -C .agk run . -json query ruleset`).
- Pass `-db <path>` before the subcommand to target an alternate graph file (defaults to `.agk/graph.json`).
- Run `.agk` unit tests with `go -C .agk test ./...`.
- **Query before assuming:** Start unfamiliar tasks by running `list`, `keywords`, or `query <terms> -depth 1`.
- **Keep entries terse and factual:** Record confirmed architecture decisions, invariants, and specs—never secrets or transient chatter. Update existing nodes instead of creating duplicates.
