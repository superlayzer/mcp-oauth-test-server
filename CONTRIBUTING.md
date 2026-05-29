# Contributing

Thanks for your interest in contributing! This server is a test fixture:
a minimal OAuth 2.1 authorization server combined with an OAuth-protected
[MCP](https://modelcontextprotocol.io) server, used to exercise MCP
clients that speak OAuth.

## Prerequisites

- Node.js 20+
- pnpm — enable via `corepack enable && corepack prepare pnpm@latest --activate`

## Local development

```bash
pnpm install
pnpm dev
```

Server starts at http://localhost:3008 (MCP endpoint at /mcp).

## Layout

- `src/app.ts` — Hono routes: OAuth metadata, registration, authorize, token, and the Bearer-gated `/mcp` endpoint
- `src/oauth-store.ts` — Durable Object holding OAuth state (clients, codes, tokens) with PKCE S256 validation; secrets and tokens are stored only as hashes
- `src/mcp.ts` — stateless MCP handler exposing the `whoami` tool
- `src/index.ts` — Worker entry; re-exports the app and the `OAuthStore` Durable Object

## Code style

- TypeScript strict mode
- External SDK subpath imports keep their `.js` per the package's exports map

## Submitting a PR

1. Fork the repository
2. Create a feature branch from `main`
3. Make your changes
4. Run `pnpm typecheck`
5. Open a pull request

## Note

Source of truth is the [Layzer monorepo](https://github.com/superlayzer/layzer). Small fixes welcome here; new capabilities should go upstream so the host-side implementation lands alongside.
