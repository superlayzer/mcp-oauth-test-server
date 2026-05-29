import { Hono } from "hono";
import type { Context } from "hono";
import { cors } from "hono/cors";
import type { Client, Env } from "./oauth-store.js";
import { handleMcpRequest } from "./mcp.js";

const SERVER_NAME = "mcp-oauth-test-server";
const SERVER_VERSION = "0.1.0";
const SUPPORTED_SCOPES = ["mcp:read", "mcp:write"];
const SUPPORTED_AUTH_METHODS = ["client_secret_post", "none"];

type Ctx = Context<{ Bindings: Env }>;

function baseUrl(c: Ctx): string {
  return new URL(c.req.url).origin;
}

function oauthStore(c: Ctx) {
  const ns = c.env.OAUTH_STORE;
  return ns.get(ns.idFromName("global"));
}

function isValidRedirectUri(uri: string): boolean {
  try {
    new URL(uri);
    return true;
  } catch {
    return false;
  }
}

function grantedScope(requested: string): string {
  return requested
    .split(" ")
    .filter((s) => SUPPORTED_SCOPES.includes(s))
    .join(" ");
}

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

type AuthParams = {
  client_id?: string;
  redirect_uri?: string;
  response_type?: string;
  code_challenge?: string;
  code_challenge_method?: string;
  scope?: string;
  state?: string;
  resource?: string;
};

async function validateAuthRequest(
  c: Ctx,
  p: AuthParams,
): Promise<{ client: Client } | { error: string }> {
  const client = p.client_id
    ? await oauthStore(c).getClient(p.client_id)
    : null;
  if (
    !client ||
    !p.redirect_uri ||
    !client.redirect_uris.includes(p.redirect_uri)
  ) {
    return { error: "invalid client_id or redirect_uri" };
  }
  if (
    p.response_type !== "code" ||
    p.code_challenge_method !== "S256" ||
    !p.code_challenge
  ) {
    return { error: "response_type=code with an S256 PKCE challenge required" };
  }
  return { client };
}

const CONSENT_HIDDEN_FIELDS = [
  "client_id",
  "redirect_uri",
  "response_type",
  "code_challenge",
  "code_challenge_method",
  "scope",
  "state",
  "resource",
] as const;

function consentPage(p: AuthParams, client: Client): string {
  const scopes = (p.scope ?? client.scope).split(" ").filter(Boolean);
  const hidden = CONSENT_HIDDEN_FIELDS.filter((k) => p[k] != null)
    .map(
      (k) =>
        `<input type="hidden" name="${k}" value="${esc(p[k] as string)}" />`,
    )
    .join("\n    ");
  return `<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Authorize</title>
    <style>
      body{font:16px system-ui;background:#0b0b0c;color:#e7e7e7;display:grid;place-items:center;min-height:100vh;margin:0}
      .card{background:#161618;border:1px solid #2a2a2e;border-radius:12px;padding:28px;max-width:380px;width:100%}
      h1{font-size:18px;margin:0 0 4px}
      p{color:#9a9aa2;margin:4px 0 16px}
      ul{margin:0 0 20px;padding-left:18px}
      .row{display:flex;gap:10px}
      button{flex:1;padding:10px;border-radius:8px;border:0;font-weight:600;cursor:pointer}
      .approve{background:#4f46e5;color:#fff}
      .deny{background:#2a2a2e;color:#e7e7e7}
      code{color:#c7c7cf}
    </style>
  </head>
  <body>
    <div class="card">
      <h1>Authorize ${esc(client.client_name ?? "this app")}</h1>
      <p>wants access to <code>${esc(p.resource ?? "this server")}</code></p>
      <ul>
        ${scopes.map((s) => `<li>${esc(s)}</li>`).join("\n        ")}
      </ul>
      <form method="post" action="/authorize">
    ${hidden}
        <div class="row">
          <button class="deny" name="decision" value="deny">Deny</button>
          <button class="approve" name="decision" value="approve">Approve</button>
        </div>
      </form>
    </div>
  </body>
</html>`;
}

const app = new Hono<{ Bindings: Env }>();

app.use(
  "*",
  cors({
    origin: "*",
    allowMethods: ["GET", "POST", "DELETE", "OPTIONS"],
    allowHeaders: [
      "Content-Type",
      "Authorization",
      "mcp-session-id",
      "Last-Event-ID",
      "mcp-protocol-version",
    ],
    // WWW-Authenticate: exposed so browser (cross-origin) clients can read the
    // 401's resource_metadata discovery hint.
    exposeHeaders: [
      "mcp-session-id",
      "mcp-protocol-version",
      "WWW-Authenticate",
    ],
  }),
);

app.get("/", (c) => c.json({ name: SERVER_NAME, version: SERVER_VERSION }));

// Served at both the bare and `/mcp`-suffixed paths so either client
// convention for deriving the metadata URL resolves.
function protectedResourceMetadata(c: Ctx) {
  const base = baseUrl(c);
  return c.json({
    resource: `${base}/mcp`,
    authorization_servers: [base],
    scopes_supported: SUPPORTED_SCOPES,
    bearer_methods_supported: ["header"],
  });
}
app.get("/.well-known/oauth-protected-resource", protectedResourceMetadata);
app.get("/.well-known/oauth-protected-resource/mcp", protectedResourceMetadata);

app.get("/.well-known/oauth-authorization-server", (c) => {
  const base = baseUrl(c);
  return c.json({
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    registration_endpoint: `${base}/register`,
    scopes_supported: SUPPORTED_SCOPES,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: SUPPORTED_AUTH_METHODS,
  });
});

app.post("/register", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const redirectUris = Array.isArray(body.redirect_uris)
    ? (body.redirect_uris as string[])
    : [];
  if (redirectUris.length === 0 || !redirectUris.every(isValidRedirectUri)) {
    return c.json({ error: "invalid_redirect_uri" }, 400);
  }
  const authMethod = body.token_endpoint_auth_method ?? "client_secret_post";
  if (!SUPPORTED_AUTH_METHODS.includes(authMethod)) {
    return c.json({ error: "invalid_client_metadata" }, 400);
  }
  const reg = await oauthStore(c).registerClient({
    redirect_uris: redirectUris,
    token_endpoint_auth_method: authMethod,
    scope: body.scope,
    client_name: body.client_name,
  });
  return c.json(reg, 201);
});

app.get("/authorize", async (c) => {
  const q = c.req.query();
  const result = await validateAuthRequest(c, q);
  if ("error" in result) return c.text(result.error, 400);
  return c.html(consentPage(q, result.client));
});

app.post("/authorize", async (c) => {
  const body = await c.req.parseBody();
  const str = (k: string) =>
    typeof body[k] === "string" ? (body[k] as string) : undefined;
  const p: AuthParams = {
    client_id: str("client_id"),
    redirect_uri: str("redirect_uri"),
    response_type: str("response_type"),
    code_challenge: str("code_challenge"),
    code_challenge_method: str("code_challenge_method"),
    scope: str("scope"),
    state: str("state"),
    resource: str("resource"),
  };
  const result = await validateAuthRequest(c, p);
  if ("error" in result) return c.text(result.error, 400);

  const url = new URL(p.redirect_uri as string);
  if (str("decision") !== "approve") {
    url.searchParams.set("error", "access_denied");
    if (p.state) url.searchParams.set("state", p.state);
    return c.redirect(url.toString(), 302);
  }

  const code = await oauthStore(c).createAuthCode({
    client_id: p.client_id as string,
    redirect_uri: p.redirect_uri as string,
    code_challenge: p.code_challenge as string,
    scope: grantedScope(p.scope ?? result.client.scope),
    resource: p.resource,
  });
  url.searchParams.set("code", code);
  if (p.state) url.searchParams.set("state", p.state);
  return c.redirect(url.toString(), 302);
});

app.post("/token", async (c) => {
  const body = await c.req.parseBody();
  const field = (key: string) =>
    typeof body[key] === "string" ? (body[key] as string) : undefined;

  const clientId = field("client_id");
  const client = clientId ? await oauthStore(c).getClient(clientId) : null;
  if (!clientId || !client) {
    return c.json({ error: "invalid_client" }, 401);
  }
  if (
    client.token_endpoint_auth_method !== "none" &&
    !(await oauthStore(c).verifyClientSecret(
      clientId,
      field("client_secret") ?? "",
    ))
  ) {
    return c.json({ error: "invalid_client" }, 401);
  }

  const grantType = field("grant_type");
  if (grantType === "authorization_code") {
    const result = await oauthStore(c).exchangeCode({
      code: field("code") ?? "",
      client_id: clientId,
      redirect_uri: field("redirect_uri") ?? "",
      code_verifier: field("code_verifier") ?? "",
      resource: field("resource"),
    });
    return c.json(result, "error" in result ? 400 : 200);
  }
  if (grantType === "refresh_token") {
    const result = await oauthStore(c).refresh({
      refresh_token: field("refresh_token") ?? "",
      client_id: clientId,
    });
    return c.json(result, "error" in result ? 400 : 200);
  }
  return c.json({ error: "unsupported_grant_type" }, 400);
});

// A missing/expired token gets a 401 with a WWW-Authenticate challenge pointing
// at the resource metadata — the header that tells a client to start the OAuth
// flow. Otherwise the validated identity is handed to the MCP `whoami` tool.
app.on(["GET", "POST", "DELETE"], "/mcp", async (c) => {
  const base = baseUrl(c);
  const auth = c.req.header("Authorization");
  const token = auth?.startsWith("Bearer ")
    ? auth.slice("Bearer ".length)
    : null;
  const grant = token ? await oauthStore(c).validateToken(token) : null;
  // Reject a missing/expired token, or one bound (RFC 8707) to another resource.
  if (!grant || (grant.resource && grant.resource !== `${base}/mcp`)) {
    c.header(
      "WWW-Authenticate",
      `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource", scope="${SUPPORTED_SCOPES.join(" ")}"`,
    );
    return c.json({ error: "invalid_token" }, 401);
  }
  if (c.req.method !== "POST") {
    return c.json({ error: "method_not_allowed" }, 405);
  }
  return handleMcpRequest(c.req.raw, grant);
});

export default app;
