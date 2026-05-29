import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import type { Grant } from "./oauth-store.js";

// Serves one MCP request in stateless mode: a fresh server per request whose
// single `whoami` tool reports the identity the access token was issued for.
export async function handleMcpRequest(
  request: Request,
  grant: Grant,
): Promise<Response> {
  const server = new McpServer({
    name: "mcp-oauth-test-server",
    version: "0.1.0",
  });

  server.registerTool(
    "whoami",
    {
      title: "Who Am I",
      description:
        "Returns the identity, client, scope, and resource the current access token was issued for. Use to confirm the OAuth flow worked.",
      inputSchema: {},
    },
    () => ({
      content: [{ type: "text", text: JSON.stringify(grant, null, 2) }],
    }),
  );

  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
  });
  await server.connect(transport);
  return transport.handleRequest(request);
}
