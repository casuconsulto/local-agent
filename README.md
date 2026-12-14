# local-agent

gated local harness: an MCP agent that runs on oz's own machine and
lets tacitus inspect it — read-only by default, with create/update/
delete tools exposed only under short-lived, path-scoped grants that
oz issues locally. the agent cannot escalate itself.

spec: [SPEC.md](SPEC.md) (v0, Dec 14, 2026). phase 0 is ssh bootstrap
over tailscale; phase 1 is the read-only agent; grants and C_UD come
in phase 2.
