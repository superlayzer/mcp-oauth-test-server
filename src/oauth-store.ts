import { DurableObject } from "cloudflare:workers";

export type Env = { OAUTH_STORE: DurableObjectNamespace<OAuthStore> };

// Short access-token TTL so the refresh flow is easy to exercise in tests.
const ACCESS_TOKEN_TTL_MS = 60 * 1000;
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;

// No real login — every authorization grants this fixed subject.
const DEMO_SUBJECT = "demo-user@example.com";

export type Client = {
  client_id: string;
  client_secret_hash?: string;
  client_id_issued_at: number;
  redirect_uris: string[];
  token_endpoint_auth_method: string;
  grant_types: string[];
  response_types: string[];
  scope: string;
  client_name?: string;
};

export type Grant = {
  client_id: string;
  scope: string;
  subject: string;
  resource?: string;
};

type StoredCode = Grant & {
  redirect_uri: string;
  code_challenge: string;
  expiresAt: number;
};

type StoredAccessToken = Grant & { expiresAt: number };

export type TokenResult = {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  refresh_token: string;
  scope: string;
};

export type TokenError = { error: string; error_description?: string };

function base64url(bytes: Uint8Array): string {
  let str = "";
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64url(bytes);
}

async function sha256(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(input),
  );
  return base64url(new Uint8Array(digest));
}

function invalidGrant(description: string): TokenError {
  return { error: "invalid_grant", error_description: description };
}

// One global instance holds all OAuth state. Bearer values (client secrets,
// codes, tokens) are keyed and stored by their SHA-256 hash, never in the
// clear — the raw value is handed to the client once and can't be recovered
// from this storage.
export class OAuthStore extends DurableObject<Env> {
  async registerClient(metadata: {
    redirect_uris?: string[];
    token_endpoint_auth_method?: string;
    grant_types?: string[];
    response_types?: string[];
    scope?: string;
    client_name?: string;
  }): Promise<Client & { client_secret?: string }> {
    const authMethod =
      metadata.token_endpoint_auth_method ?? "client_secret_post";
    const secret = authMethod === "none" ? undefined : randomToken(32);
    const client: Client = {
      client_id: randomToken(16),
      client_secret_hash: secret ? await sha256(secret) : undefined,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      redirect_uris: metadata.redirect_uris ?? [],
      token_endpoint_auth_method: authMethod,
      grant_types: metadata.grant_types ?? [
        "authorization_code",
        "refresh_token",
      ],
      response_types: metadata.response_types ?? ["code"],
      scope: metadata.scope ?? "mcp:read mcp:write",
      client_name: metadata.client_name,
    };
    await this.ctx.storage.put(`client:${client.client_id}`, client);
    return { ...client, client_secret: secret };
  }

  getClient(clientId: string): Promise<Client | undefined> {
    return this.ctx.storage.get<Client>(`client:${clientId}`);
  }

  async verifyClientSecret(clientId: string, secret: string): Promise<boolean> {
    const client = await this.getClient(clientId);
    return (
      !!client?.client_secret_hash &&
      (await sha256(secret)) === client.client_secret_hash
    );
  }

  async createAuthCode(params: {
    client_id: string;
    redirect_uri: string;
    code_challenge: string;
    scope: string;
    resource?: string;
  }): Promise<string> {
    const code = randomToken(32);
    const stored: StoredCode = {
      client_id: params.client_id,
      scope: params.scope,
      subject: DEMO_SUBJECT,
      resource: params.resource,
      redirect_uri: params.redirect_uri,
      code_challenge: params.code_challenge,
      expiresAt: Date.now() + AUTH_CODE_TTL_MS,
    };
    await this.ctx.storage.put(`code:${await sha256(code)}`, stored);
    return code;
  }

  async exchangeCode(params: {
    code: string;
    client_id: string;
    redirect_uri: string;
    code_verifier: string;
    resource?: string;
  }): Promise<TokenResult | TokenError> {
    const key = `code:${await sha256(params.code)}`;
    const code = await this.ctx.storage.get<StoredCode>(key);
    await this.ctx.storage.delete(key); // codes are single-use
    if (!code) return invalidGrant("unknown code");
    if (code.expiresAt < Date.now()) return invalidGrant("code expired");
    if (code.client_id !== params.client_id)
      return invalidGrant("client mismatch");
    if (code.redirect_uri !== params.redirect_uri)
      return invalidGrant("redirect_uri mismatch");
    if ((await sha256(params.code_verifier)) !== code.code_challenge)
      return invalidGrant("PKCE verification failed");
    return this.issueTokens({
      client_id: code.client_id,
      scope: code.scope,
      subject: code.subject,
      resource: code.resource ?? params.resource,
    });
  }

  async refresh(params: {
    refresh_token: string;
    client_id: string;
  }): Promise<TokenResult | TokenError> {
    const key = `refresh:${await sha256(params.refresh_token)}`;
    const grant = await this.ctx.storage.get<Grant>(key);
    await this.ctx.storage.delete(key); // refresh tokens rotate on use
    if (!grant) return invalidGrant("unknown refresh token");
    if (grant.client_id !== params.client_id)
      return invalidGrant("client mismatch");
    return this.issueTokens(grant);
  }

  async validateToken(accessToken: string): Promise<Grant | null> {
    const key = `token:${await sha256(accessToken)}`;
    const token = await this.ctx.storage.get<StoredAccessToken>(key);
    if (!token) return null;
    if (token.expiresAt < Date.now()) {
      await this.ctx.storage.delete(key);
      return null;
    }
    return {
      client_id: token.client_id,
      scope: token.scope,
      subject: token.subject,
      resource: token.resource,
    };
  }

  private async issueTokens(grant: Grant): Promise<TokenResult> {
    const accessToken = randomToken(32);
    const refreshToken = randomToken(32);
    const access: StoredAccessToken = {
      ...grant,
      expiresAt: Date.now() + ACCESS_TOKEN_TTL_MS,
    };
    await this.ctx.storage.put(`token:${await sha256(accessToken)}`, access);
    await this.ctx.storage.put(`refresh:${await sha256(refreshToken)}`, grant);
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: Math.floor(ACCESS_TOKEN_TTL_MS / 1000),
      refresh_token: refreshToken,
      scope: grant.scope,
    };
  }
}
