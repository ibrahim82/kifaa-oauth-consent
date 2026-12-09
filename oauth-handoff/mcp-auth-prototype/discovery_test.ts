import { assertEquals, assertThrows } from "jsr:@std/assert@1";
import {
  bearerChallenge,
  metadataPathMatches,
  metadataUrlForResource,
  protectedResourceMetadata,
} from "./discovery.ts";

const resource = "https://irndyfldacwobzfkmxss.supabase.co/functions/v1/kifaa-mcp";
const issuer = "https://irndyfldacwobzfkmxss.supabase.co/auth/v1";

Deno.test("builds a function-scoped RFC 9728 metadata URL", () => {
  assertEquals(
    metadataUrlForResource(resource),
    resource + "/.well-known/oauth-protected-resource",
  );
});

Deno.test("matches only the exact metadata route", () => {
  const metadataUrl = metadataUrlForResource(resource);
  assertEquals(metadataPathMatches(metadataUrl, resource), true);
  assertEquals(metadataPathMatches(metadataUrl + "?x=1", resource), false);
  assertEquals(metadataPathMatches(metadataUrl + "/extra", resource), false);
  assertEquals(metadataPathMatches("https://attacker.invalid/.well-known/oauth-protected-resource", resource), false);
});

Deno.test("publishes the exact resource and authorization-server issuer", () => {
  assertEquals(protectedResourceMetadata(resource, issuer), {
    resource,
    authorization_servers: [issuer],
    bearer_methods_supported: ["header"],
  });
});

Deno.test("advertises the metadata URL in a Bearer challenge", () => {
  assertEquals(
    bearerChallenge(metadataUrlForResource(resource)),
    `Bearer resource_metadata="${resource}/.well-known/oauth-protected-resource"`,
  );
});

Deno.test("rejects non-HTTPS resource and metadata URLs", () => {
  assertThrows(() => metadataUrlForResource("http://resource.example/mcp"));
  assertThrows(() => bearerChallenge("http://resource.example/metadata"));
});
