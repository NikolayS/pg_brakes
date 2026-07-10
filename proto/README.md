# `proto/` — wire/IPC protocol definitions (placeholder)

This directory is an intentional placeholder for protocol/IDL definitions that
may be introduced when a current ADR and consuming implementation require them.
Nothing in this directory is built or deployed in v0.1.

## What lands here later

- A future **warden ↔ proxy** authenticated circuit-breaker protocol. The current
  proxy does not consume warden breaker state.
- Cross-process proposal/ticket contracts that need a language-neutral schema.
  The current agent-facing MCP server is the native Rust `pgb-mcp`.
- Any cross-process message schemas (e.g. audit anchoring hand-off) that need a
  language-neutral definition.

## What is intentionally NOT here yet

Nothing is generated or built from `proto/`. IDL is added incrementally as each
protocol is designed and red/green-tested; schemas are not defined before a
consumer exists.

> Current authority: [`capabilities.json`](../capabilities.json) and
> [`ADR-0001`](../docs/adr/0001-v0-1-safety-postures.md). Files under
> [`docs/spec/`](../docs/spec/) are frozen historical design records. License:
> Apache-2.0.
