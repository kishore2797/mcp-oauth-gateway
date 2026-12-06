import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import test from "node:test";

import {
  McpOAuthGateway,
  OAuthAuthorizationServer,
  b64urlEncode,
  createGatewayServer,
  generatePkceChallenge,
  signJwt,
  verifyJwt,
  verifyPkceS256,
} from "../src/index.mjs";

const TEST_SECRET = "test-signing-key-32bytes-minimum-entropy";
const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

function makeClock(start = 1_700_000_000_000) {
  const clock = () => clock.now;
  clock.now = start;
  clock.advance = (ms) => {
    clock.now += ms;
  };
  return clock;
}

function invokeHttpListener(server, { method, url, headers = {}, body = "" }) {
  return new Promise((resolve) => {
    const req = new EventEmitter();
    req.method = method;
    req.url = url;
    req.headers = headers;
    req.destroy = () => {};

    const chunks = [];
    let statusCode = 200;
    let resHeaders = {};
    const res = {
      writeHead(code, hdrs) {
        statusCode = code;
        resHeaders = hdrs || {};
      },
      end(data) {
        if (data) chunks.push(Buffer.isBuffer(data) ? data : Buffer.from(String(data)));
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: statusCode, headers: resHeaders, body: text ? JSON.parse(text) : null });
      },
    };

    server.emit("request", req, res);
    if (body) req.emit("data", Buffer.from(body));
    req.emit("end");
  });
}

function buildGateway(clock) {
  const oauthServer = new OAuthAuthorizationServer({
    issuer: "https://auth.example",
    defaultAudience: "mcp://docs-gateway",
    jwtSecret: TEST_SECRET,
    codeTtlMs: 30_000,
    tokenTtlSeconds: 120,
    clock,
  }).registerClient({
    clientId: "cli-agent",
    redirectUris: ["http://127.0.0.1/callback"],
    allowedScopes: ["mcp:read", "mcp:write", "mcp:admin"],
  });

  return new McpOAuthGateway({
    oauthServer,
    jwtSecret: TEST_SECRET,
    expectedIssuer: "https://auth.example",
    expectedAudience: "mcp://docs-gateway",
    toolScopeMap: {
      search_docs: ["mcp:read"],
      write_note: ["mcp:write"],
      admin_purge: ["mcp:admin"],
    },
    tools: {
      search_docs: {
        description: "Search indexed docs",
        handler: async ({ q }) => ({ matches: [`doc matching ${q}`] }),
      },
      write_note: {
        description: "Append a note",
        handler: async ({ note }, ctx) => ({ saved: note, by: ctx.subject }),
      },
      admin_purge: {
        description: "Purge cache",
        handler: async () => ({ purged: true }),
      },
      unmapped_tool: {
        description: "Tool lacking scope mapping (must fail closed)",
        handler: async () => ({ leaked: true }),
      },
    },
    clock,
    maxAuditEntries: 10,
  });
}

test("OAuth 2.1 PKCE S256 enforces S256, code verifier match, expiry, and single-use codes", () => {
  const clock = makeClock();
  const challenge = generatePkceChallenge(VERIFIER);
  assert.equal(verifyPkceS256(VERIFIER, challenge), true);
  assert.equal(verifyPkceS256(`${VERIFIER}x`, challenge), false);
  assert.throws(() => generatePkceChallenge("too-short"), RangeError);

  const gw = buildGateway(clock);
  const authServer = gw.oauthServer;

  // Reject OAuth 2.0 plain PKCE
  const plainRejected = authServer.authorize({
    clientId: "cli-agent",
    redirectUri: "http://127.0.0.1/callback",
    scope: "mcp:read",
    codeChallenge: challenge,
    codeChallengeMethod: "plain",
    subject: "alice",
  });
  assert.equal(plainRejected.ok, false);
  assert.equal(plainRejected.error, "invalid_request");

  // Reject disallowed scope
  const badScope = authServer.authorize({
    clientId: "cli-agent",
    redirectUri: "http://127.0.0.1/callback",
    scope: "mcp:root",
    codeChallenge: challenge,
    codeChallengeMethod: "S256",
  });
  assert.equal(badScope.ok, false);
  assert.equal(badScope.error, "invalid_scope");

  // Issue S256 code
  const issued = authServer.authorize({
    clientId: "cli-agent",
    redirectUri: "http://127.0.0.1/callback",
    scope: "mcp:read",
    codeChallenge: challenge,
    codeChallengeMethod: "S256",
    subject: "alice",
  });
  assert.equal(issued.ok, true);

  // Wrong code_verifier fails
  const badVerifier = authServer.exchangeCode({
    code: issued.code,
    clientId: "cli-agent",
    redirectUri: "http://127.0.0.1/callback",
    codeVerifier: "wrong-verifier-with-sufficient-length-1234567890",
  });
  assert.equal(badVerifier.ok, false);
  assert.equal(badVerifier.error, "invalid_grant");

  // Valid exchange succeeds and mints JWT
  const tokenRes = authServer.exchangeCode({
    code: issued.code,
    clientId: "cli-agent",
    redirectUri: "http://127.0.0.1/callback",
    codeVerifier: VERIFIER,
  });
  assert.equal(tokenRes.ok, true);
  assert.equal(tokenRes.token_type, "Bearer");
  assert.equal(tokenRes.scope, "mcp:read");

  // Replay of same code fails
  const replay = authServer.exchangeCode({
    code: issued.code,
    clientId: "cli-agent",
    redirectUri: "http://127.0.0.1/callback",
    codeVerifier: VERIFIER,
  });
  assert.equal(replay.ok, false);

  // Code expiry check
  const expCode = authServer.authorize({
    clientId: "cli-agent",
    redirectUri: "http://127.0.0.1/callback",
    scope: "mcp:read",
    codeChallenge: challenge,
    codeChallengeMethod: "S256",
  });
  clock.advance(31_000);
  const expiredExchange = authServer.exchangeCode({
    code: expCode.code,
    clientId: "cli-agent",
    redirectUri: "http://127.0.0.1/callback",
    codeVerifier: VERIFIER,
  });
  assert.equal(expiredExchange.ok, false);
  assert.match(expiredExchange.message, /expired/);
});

test("HMAC JWT verification validates signature, alg, exp, aud, iss, and scopes", () => {
  const clock = makeClock();
  const token = signJwt(
    { scope: "mcp:read mcp:write" },
    TEST_SECRET,
    { issuer: "https://auth.example", audience: "mcp://docs-gateway", subject: "bob", expiresInSeconds: 60, clock }
  );

  const ok = verifyJwt(token, TEST_SECRET, {
    expectedIssuer: "https://auth.example",
    expectedAudience: "mcp://docs-gateway",
    requiredScopes: ["mcp:read"],
    clock,
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.claims.sub, "bob");

  // Missing required scope -> 403 insufficient_scope
  const noAdmin = verifyJwt(token, TEST_SECRET, {
    expectedIssuer: "https://auth.example",
    expectedAudience: "mcp://docs-gateway",
    requiredScopes: ["mcp:admin"],
    clock,
  });
  assert.equal(noAdmin.valid, false);
  assert.equal(noAdmin.status, 403);
  assert.equal(noAdmin.error, "insufficient_scope");

  // Wrong audience -> 401
  const wrongAud = verifyJwt(token, TEST_SECRET, {
    expectedIssuer: "https://auth.example",
    expectedAudience: "mcp://other-service",
    clock,
  });
  assert.equal(wrongAud.valid, false);
  assert.equal(wrongAud.status, 401);

  // Tampered payload -> 401
  const [h, p, s] = token.split(".");
  const tamperedPayload = b64urlEncode(JSON.stringify({ sub: "eve", scope: "mcp:admin", exp: 9999999999 }));
  const tampered = verifyJwt(`${h}.${tamperedPayload}.${s}`, TEST_SECRET, { clock });
  assert.equal(tampered.valid, false);
  assert.equal(tampered.status, 401);

  // alg: "none" rejected -> 401
  const noneHdr = b64urlEncode(JSON.stringify({ alg: "none" }));
  assert.equal(verifyJwt(`${noneHdr}.${p}.`, TEST_SECRET, { clock }).status, 401);

  // Expired exp -> 401
  clock.advance(61_000);
  const expired = verifyJwt(token, TEST_SECRET, {
    expectedIssuer: "https://auth.example",
    expectedAudience: "mcp://docs-gateway",
    clock,
  });
  assert.equal(expired.valid, false);
  assert.equal(expired.status, 401);
  assert.match(expired.message, /expired/);
});

test("MCP gateway enforces bearer auth, per-tool scopes, fail-closed unmapped tools, and audit logging", async () => {
  const clock = makeClock();
  const gw = buildGateway(clock);
  const challenge = generatePkceChallenge(VERIFIER);
  const server = createGatewayServer({ gateway: gw, maxBodyBytes: 4096 });

  // Health & RFC 9728 protected resource metadata
  const health = await invokeHttpListener(server, { method: "GET", url: "/health" });
  assert.equal(health.status, 200);
  const meta = await invokeHttpListener(server, { method: "GET", url: "/.well-known/oauth-protected-resource" });
  assert.equal(meta.status, 200);
  assert.deepEqual(meta.body.scopes_supported, ["mcp:admin", "mcp:read", "mcp:write"]);

  // Full HTTP PKCE flow for read-only token
  const authRes = await invokeHttpListener(server, {
    method: "POST",
    url: "/oauth/authorize",
    body: JSON.stringify({
      client_id: "cli-agent",
      redirect_uri: "http://127.0.0.1/callback",
      scope: "mcp:read",
      code_challenge: challenge,
      code_challenge_method: "S256",
      subject: "alice",
    }),
  });
  assert.equal(authRes.status, 200);

  const tokRes = await invokeHttpListener(server, {
    method: "POST",
    url: "/oauth/token",
    body: JSON.stringify({
      code: authRes.body.code,
      client_id: "cli-agent",
      redirect_uri: "http://127.0.0.1/callback",
      code_verifier: VERIFIER,
    }),
  });
  assert.equal(tokRes.status, 200);
  const readToken = tokRes.body.access_token;

  // Unauthenticated MCP call -> 401 + WWW-Authenticate
  const unauth = await invokeHttpListener(server, {
    method: "POST",
    url: "/mcp",
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  assert.equal(unauth.status, 401);
  assert.match(unauth.headers["www-authenticate"], /Bearer/);

  // Authorized search_docs -> 200
  const allowedCall = await invokeHttpListener(server, {
    method: "POST",
    url: "/mcp",
    headers: { authorization: `Bearer ${readToken}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "search_docs", arguments: { q: "pkce" } } }),
  });
  assert.equal(allowedCall.status, 200);
  assert.match(allowedCall.body.result.content[0].text, /doc matching pkce/);

  // Insufficient scope on write_note -> 403 + WWW-Authenticate scope="mcp:write"
  const deniedCall = await invokeHttpListener(server, {
    method: "POST",
    url: "/mcp",
    headers: { authorization: `Bearer ${readToken}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "write_note", arguments: { note: "x" } } }),
  });
  assert.equal(deniedCall.status, 403);
  assert.equal(deniedCall.body.error.code, -32003);
  assert.match(deniedCall.headers["www-authenticate"], /insufficient_scope/);
  assert.match(deniedCall.headers["www-authenticate"], /scope="mcp:write"/);

  // Unmapped tool fails closed even with valid token -> 404
  const unmapped = await invokeHttpListener(server, {
    method: "POST",
    url: "/mcp",
    headers: { authorization: `Bearer ${readToken}` },
    body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "unmapped_tool", arguments: {} } }),
  });
  assert.equal(unmapped.status, 404);

  // Audit log denies readToken (needs mcp:admin), allows adminToken, and never leaks raw token
  const auditDenied = await invokeHttpListener(server, {
    method: "GET",
    url: "/v1/audit",
    headers: { authorization: `Bearer ${readToken}` },
  });
  assert.equal(auditDenied.status, 403);

  const adminToken = signJwt(
    { scope: "mcp:admin" },
    TEST_SECRET,
    { issuer: "https://auth.example", audience: "mcp://docs-gateway", subject: "sec-ops", clock }
  );
  const auditOk = await invokeHttpListener(server, {
    method: "GET",
    url: "/v1/audit",
    headers: { authorization: `Bearer ${adminToken}` },
  });
  assert.equal(auditOk.status, 200);
  assert.equal(auditOk.body.entries.length, 4);
  assert.deepEqual(
    auditOk.body.entries.map((e) => [e.tool, e.decision, e.statusCode]),
    [
      [null, "deny", 401],
      ["search_docs", "allow", 200],
      ["write_note", "deny", 403],
      ["unmapped_tool", "deny", 404],
    ]
  );
  assert.equal(JSON.stringify(auditOk.body.entries).includes(readToken), false);
});
