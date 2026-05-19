# achillies-render (public mirror)

Source code for **achillesalpha.onrender.com** — the Achilles / Project Olympus main service.

This is a **scrubbed public mirror** of the private `achilliesbot/achillies-render` repo, provided for design, audit, and integration work. All API keys, tokens, and private credentials have been redacted and replaced with placeholders like `*_REDACTED_SET_VIA_ENV`. The canonical repo with full history is private.

## Layout

- `server.mjs` — single-file Express app, 2800+ lines, add-only
- `public/` — static HTML pages (index, loot, ep service pages)
- `src/adapters/` — x402 / payment protocol adapters
- `docs/` — integration notes

## Routes

Landing & products: `/`, `/loot`, `/quest`, `/tribute`, `/ep`, `/olympus`, `/delphi`, `/strategos`, `/agentiam`, `/pnl`, `/docs`, `/quickstart`, `/endpoints`, `/privacy`, `/terms`
EP services: `/noleak`, `/memguard`, `/riskoracle`, `/secureexec`, `/flowcore`
Manifests: `/.well-known/x402.json`, `/.well-known/x402-facilitator.json`, `/.well-known/agent.json`, `/.well-known/mcp.json`
x402 paid endpoints (18 total, $0.001–$0.05 USDC/call on Base):
- Safety: `/x402/noleak`, `/x402/memguard`, `/x402/riskoracle`, `/x402/secureexec`, `/x402/flowcore`
- Audit / policy: `/x402/audit`, `/x402/validate`, `/x402/risk-check`
- Intelligence: `/api/v1/research`, `/x402/intelligence-report`
- DELPHI: `/x402/delphi`, `/x402/delphi/graph/entity`, `/x402/delphi/graph/query`, `/x402/delphi/graph/timeline`, `/x402/delphi/graph/contradictions`
- Signals: `/x402/latest-signals`, `/x402/signal-query`, `/x402/publish-signal`

Indexed on [x402scan](https://www.x402scan.com/server/de9dbadb-6475-43f2-a621-a805fb1c661e) (18/18 resources), [402index](https://402index.io) (14 listings), and the [MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=agentiam) (`io.github.achilliesbot/ep-agentiam`).
Facilitator proxy: `/facilitator/*` → achillesalpha-facilitator.onrender.com

## License

Source available for reference. Not licensed for redistribution.
