# sprut-contracts — project rules

Part of the Sprut project. The main rules, docs, agents and skills live in the `sprut-docs` repo (`C:\dev projects\Sprut`); they apply here too.

## graphify — mandatory for code

This repo keeps a local graphify knowledge graph in `graphify-out/` (gitignored; git hooks from `graphify hook install` refresh it after commit/checkout/merge).
- Before the first grep, search or source-file read for a code question, run `graphify query "<question>"` here. Read raw files only for lines the graph located. Use `graphify path "<A>" "<B>"`, `graphify explain "<X>"` and `graphify affected "<X>"` for relationships and change impact.
- If `graphify-out/graph.json` is missing or stale, run `graphify update .` first (AST-only, no API cost). Never skip the graph because it is missing.
- After changing code, run `graphify update .` before handing over.
- Put these rules in every subagent prompt that touches this repo.

## Builds and tokens

- Validate with `python tools/validate.py` (stdlib only); `buf lint` for Protobuf changes.
- Print failures only; quote only failing lines in reports. One full clean build per increment.
- Never run two builds in this working copy at the same time.
