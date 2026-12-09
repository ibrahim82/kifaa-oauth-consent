import { assertEquals, assert } from "jsr:@std/assert@1";
import { createMcpHandler, McpServer } from "npm:@modelcontextprotocol/server@2.4.0";
import { z } from "npm:zod@4.3.6";

// Exercise the exact SDK entry used by the Edge Function. The 2025-era
// Streamable HTTP fallback is explicitly stateless: no MCP session ID is
// issued, and a later request succeeds without a session header.
function createTestHandler() {
  const server = new McpServer({ name: "kifaa-stateless-test", version: "0.1.0" });
  server.registerTool(
    "ping",
    { description: "Stateless transport test", inputSchema: z.object({}) },
    async () => ({ content: [{ type: "text" as const, text: "pong" }] }),
  );
  return createMcpHandler(() => server, { legacy: "stateless" });
}

function post(body: unknown): Request {
  return new Request("https://example.test/mcp", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify(body),
  });
}

Deno.test("stateless Streamable HTTP initialize issues no MCP session ID", async () => {
  const handler = createTestHandler();
  const response = await handler.fetch(post({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "kifaa-test", version: "0.1.0" },
    },
  }));

  assertEquals(response.status, 200);
  assertEquals(response.headers.get("mcp-session-id"), null);
  const payload = await response.json();
  assertEquals(payload.jsonrpc, "2.0");
  assertEquals(payload.id, 1);
  assert(payload.result?.protocolVersion);
  await handler.close();
});

Deno.test("subsequent tool call succeeds without an MCP session header", async () => {
  const handler = createTestHandler();
  const response = await handler.fetch(post({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "ping", arguments: {} },
  }));

  assertEquals(response.status, 200);
  assertEquals(response.headers.get("mcp-session-id"), null);
  const payload = await response.json();
  assertEquals(payload.jsonrpc, "2.0");
  assertEquals(payload.id, 2);
  assertEquals(payload.result?.content?.[0]?.text, "pong");
  await handler.close();
});
