# mcp-oauth-test-server

A minimal OAuth 2.1 authorization server + OAuth-protected [MCP](https://modelcontextprotocol.io) server, for testing MCP clients that speak OAuth.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D20-brightgreen)](https://nodejs.org)

## What is this?

A self-contained test fixture: one Cloudflare Worker that acts as **both** an OAuth 2.1 authorization server and an OAuth-protected MCP server. Point an MCP client's OAuth flow at it to exercise discovery, dynamic client registration, PKCE, token exchange, and refresh end to end — no third-party identity provider required.

> **For testing only.** It auto-approves every authorization (no login or consent screen), issues short-lived opaque tokens, and grants a fixed demo identity. Do not use it to protect anything real.

## What it implements

| Endpoint | Purpose |
|----------|---------|
| `GET /.well-known/oauth-protected-resource` | Protected-resource metadata (RFC 9728) |
| `GET /.well-known/oauth-authorization-server` | Authorization-server metadata (RFC 8414) |
| `POST /register` | Dynamic client registration (RFC 7591) — confidential and public clients |
| `GET /authorize` | Authorization code + PKCE (S256 required), auto-approved |
| `POST /token` | `authorization_code` and `refresh_token` grants |
| `GET/POST/DELETE /mcp` | Bearer-protected MCP endpoint with a `whoami` tool |

A request to `/mcp` without a valid token returns `401` with a `WWW-Authenticate` header advertising the protected-resource metadata, so a compliant client can begin discovery automatically. Access tokens expire after 60 seconds to make the refresh path easy to test.

## Quick start

This project uses [pnpm](https://pnpm.io). If you don't have it, enable it via the Node.js corepack shim that ships with Node 20+:

```bash
corepack enable
corepack prepare pnpm@latest --activate
```

Then:

```bash
pnpm install
pnpm dev
```

Server runs at `http://localhost:3008` (MCP endpoint at `/mcp`).

## The `whoami` tool

Once a client completes the OAuth flow and connects with a Bearer token, the `whoami` tool reports the identity, client id, scopes, and resource the token was issued for — a simple way to confirm the whole flow worked.

## Deploy to Cloudflare Workers

```bash
pnpm exec wrangler login
pnpm run deploy
```

Your server URL: `https://mcp-oauth-test-server.<your-subdomain>.workers.dev/mcp`

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
