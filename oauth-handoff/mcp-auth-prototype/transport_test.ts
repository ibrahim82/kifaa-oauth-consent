import { assertEquals, assert } from "jsr:@std/assert@1";
import { createMcpHandler, McpServer } from "npm:@modelcontextprotocol/server@2.4.0";
import { z } from "npm:zod@4.3.6";

// Exercise the exact SDK entry used by the Edge Function. The 2025-era
// Streamable HTTP fallback is explicitly stateless and JSON-only: no MCP
// session ID is issued, and later requests need no session header.
function createTestHandler() {
  const server = new McpServer({ name: "kifaa-stateless-test", version: "0.1.0" });
  server.registerTool(
    "ping",
    { description: "Stateless transport test", inputSchema: z.object({}) },
    async () => ({ content: [{ type: "text" as const, text: "pong" }] }),
  );
  return createMcpHandler(() => server, {
    legacy: "stateless",
    responseMode: "json",
  });
}

type McpResponse = {
  jsonrpc?: string;
  id?: number;
  result?: {
    protocolVersion?: string;
    content?: Array<{ text?: string }>;
  };
};

async function readSsePayload(response: Response): Promise<McpResponse> {
  const body = await response.text();
  const dataLine = body.replaceAll("\r", "").split("\n").find((line) => line.startsWith("data: "));
  if (!dataLine) throw new Error("Expected an MCP SSE data frame.");
  return JSON.parse(dataLine.slice("data: ".length));
}

function post(body: unknown, protocolVersion?: string): Request {
  const headers = new Headers({
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  });
  if (protocolVersion) headers.set("mcp-protocol-version", protocolVersion);
  return new Request("https://example.test/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

Deno.test("initialize and subsequent tool call work without an MCP session ID", async () => {
  const handler = createTestHandler();
  try {
    const initialize = await handler.fetch(post({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "kifaa-test", version: "0.1.0" },
      },
    }));

    assertEquals(initialize.status, 200);
    assertEquals(initialize.headers.get("mcp-session-id"), null);
    const initialized = await readSsePayload(initialize);
    assertEquals(initialized.jsonrpc, "2.0");
    assertEquals(initialized.id, 1);
    assert(initialized.result?.protocolVersion);

    const notification = await handler.fetch(post({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    }, "2025-11-25"));
    assertEquals(notification.status, 202);
    assertEquals(notification.headers.get("mcp-session-id"), null);

    const toolCall = await handler.fetch(post({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "ping", arguments: {} },
    }, "2025-11-25"));

    assertEquals(toolCall.status, 200);
    assertEquals(toolCall.headers.get("mcp-session-id"), null);
    const result = await readSsePayload(toolCall);
    assertEquals(result.jsonrpc, "2.0");
    assertEquals(result.id, 2);
    assertEquals(result.result?.content?.[0]?.text, "pong");
  } finally {
    await handler.close();
  }
});
