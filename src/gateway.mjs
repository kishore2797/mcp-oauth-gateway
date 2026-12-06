import http from "node:http";

import { OAuthAuthorizationServer, verifyJwt } from "./oauth.mjs";

export const MAX_BODY_BYTES = 1024 * 1024;

function jsonResponse(status, body, headers = {}) {
  return { status, headers, body };
}

function rpcError(id, code, message, data) {
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error: { code, message, ...(data !== undefined ? { data } : {}) },
  };
}

export class McpOAuthGateway {
  constructor({
    oauthServer,
    jwtSecret,
    expectedIssuer = "https://auth.local",
    expectedAudience = "mcp://gateway",
    toolScopeMap = {},
    tools = {},
    auditScopes = ["mcp:admin"],
    clock = () => Date.now(),
    maxAuditEntries = 1000,
  } = {}) {
    if (!jwtSecret || typeof jwtSecret !== "string") {
      throw new TypeError("jwtSecret must be a non-empty string");
    }
    this.oauthServer =
      oauthServer ||
      new OAuthAuthorizationServer({
        issuer: expectedIssuer,
        defaultAudience: expectedAudience,
        jwtSecret,
        clock,
      });
    this.jwtSecret = jwtSecret;
    this.expectedIssuer = expectedIssuer;
    this.expectedAudience = expectedAudience;
    this.toolScopeMap = { ...toolScopeMap };
    this.tools = { ...tools };
    this.auditScopes = [...auditScopes];
    this.clock = clock;
    this.maxAuditEntries = maxAuditEntries;
    this.auditLog = [];
    this.auditSeq = 0;
  }

  #recordAudit({ subject = null, method, tool = null, requiredScopes = [], grantedScopes = [], decision, reason, statusCode }) {
    this.auditSeq += 1;
    this.auditLog.push({
      seq: this.auditSeq,
      ts: this.clock(),
      subject,
      method,
      tool,
      requiredScopes: [...requiredScopes],
      grantedScopes: [...grantedScopes],
      decision,
      reason,
      statusCode,
    });
    if (this.auditLog.length > this.maxAuditEntries) {
      this.auditLog.splice(0, this.auditLog.length - this.maxAuditEntries);
    }
  }

  getAuditLog({ subject, decision, tool } = {}) {
    return this.auditLog
      .filter(
        (e) =>
          (subject === undefined || e.subject === subject) &&
          (decision === undefined || e.decision === decision) &&
          (tool === undefined || e.tool === tool)
      )
      .map((e) => ({ ...e }));
  }

  #authenticate(headers, requiredScopes = []) {
    const auth = headers?.authorization ?? headers?.Authorization ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(String(auth).trim());
    if (!match) {
      return {
        valid: false,
        status: 401,
        error: "invalid_token",
        message: "Missing or malformed Authorization Bearer header",
      };
    }
    return verifyJwt(match[1].trim(), this.jwtSecret, {
      expectedIssuer: this.expectedIssuer,
      expectedAudience: this.expectedAudience,
      requiredScopes,
      clock: this.clock,
    });
  }

  #bearerChallenge(authResult, requiredScopes = []) {
    const parts = [`Bearer resource_metadata="/.well-known/oauth-protected-resource"`, `error="${authResult.error}"`];
    if (authResult.error === "insufficient_scope" && requiredScopes.length > 0) {
      parts.push(`scope="${requiredScopes.join(" ")}"`);
    }
    return parts.join(", ");
  }

  async dispatch({ method, url, headers = {}, rawBody = "" }) {
    const { pathname } = new URL(url, "http://localhost");

    if (pathname === "/health") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" });
      return jsonResponse(200, { status: "ok" });
    }

    if (pathname === "/.well-known/oauth-protected-resource") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" });
      const allScopes = [...new Set([...Object.values(this.toolScopeMap).flat(), ...this.auditScopes])].sort();
      return jsonResponse(200, {
        resource: this.expectedAudience,
        authorization_servers: [this.expectedIssuer],
        bearer_methods_supported: ["header"],
        scopes_supported: allScopes,
      });
    }

    if (pathname === "/v1/audit") {
      if (method !== "GET") return jsonResponse(405, { error: "method_not_allowed" });
      const auth = this.#authenticate(headers, this.auditScopes);
      if (!auth.valid) {
        return jsonResponse(
          auth.status,
          { error: auth.error, message: auth.message },
          { "www-authenticate": this.#bearerChallenge(auth, this.auditScopes) }
        );
      }
      return jsonResponse(200, { entries: this.getAuditLog() });
    }

    if (pathname === "/oauth/authorize" || pathname === "/oauth/token") {
      if (method !== "POST") return jsonResponse(405, { error: "method_not_allowed" });
      let body;
      try {
        body = JSON.parse(rawBody || "null");
      } catch {
        return jsonResponse(400, { error: "invalid_request", message: "Invalid JSON body" });
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return jsonResponse(400, { error: "invalid_request", message: "Body must be a JSON object" });
      }
      if (pathname === "/oauth/authorize") {
        const res = this.oauthServer.authorize({
          clientId: body.client_id,
          redirectUri: body.redirect_uri,
          scope: body.scope ?? "",
          codeChallenge: body.code_challenge,
          codeChallengeMethod: body.code_challenge_method ?? "S256",
          subject: body.subject ?? "user-1",
          resource: body.resource,
        });
        return jsonResponse(res.ok ? 200 : res.status, res);
      }
      const res = this.oauthServer.exchangeCode({
        code: body.code,
        clientId: body.client_id,
        redirectUri: body.redirect_uri,
        codeVerifier: body.code_verifier,
      });
      return jsonResponse(res.ok ? 200 : res.status, res);
    }

    if (pathname !== "/mcp") {
      return jsonResponse(404, { error: "not_found", message: `Unknown route: ${pathname}` });
    }
    if (method !== "POST") {
      return jsonResponse(405, { error: "method_not_allowed" });
    }

    const baseAuth = this.#authenticate(headers, []);
    if (!baseAuth.valid) {
      this.#recordAudit({
        method: "http.auth",
        decision: "deny",
        reason: baseAuth.message,
        statusCode: baseAuth.status,
      });
      return jsonResponse(
        baseAuth.status,
        rpcError(null, -32001, baseAuth.message, { error: baseAuth.error }),
        { "www-authenticate": this.#bearerChallenge(baseAuth) }
      );
    }

    let req;
    try {
      req = JSON.parse(rawBody || "null");
    } catch {
      return jsonResponse(400, rpcError(null, -32700, "Parse error"));
    }
    if (!req || typeof req !== "object" || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return jsonResponse(400, rpcError(req?.id ?? null, -32600, "Invalid JSON-RPC 2.0 Request"));
    }

    const subject = baseAuth.claims.sub ?? null;
    const grantedScopes = baseAuth.scopes;

    if (req.method === "initialize") {
      this.#recordAudit({
        subject,
        method: req.method,
        grantedScopes,
        decision: "allow",
        reason: "ok",
        statusCode: 200,
      });
      return jsonResponse(200, {
        jsonrpc: "2.0",
        id: req.id ?? null,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "mcp-oauth-gateway", version: "1.0.0" },
        },
      });
    }

    if (req.method === "tools/list") {
      const scopeSet = new Set(grantedScopes);
      const list = Object.entries(this.tools).map(([name, def]) => {
        const reqScopes = this.toolScopeMap[name] || [];
        return {
          name,
          description: def.description || "",
          inputSchema: def.inputSchema || { type: "object" },
          requiredScopes: reqScopes,
          authorized: reqScopes.every((s) => scopeSet.has(s)),
        };
      });
      this.#recordAudit({
        subject,
        method: req.method,
        grantedScopes,
        decision: "allow",
        reason: "ok",
        statusCode: 200,
      });
      return jsonResponse(200, { jsonrpc: "2.0", id: req.id ?? null, result: { tools: list } });
    }

    if (req.method === "tools/call") {
      const toolName = req.params?.name;
      if (typeof toolName !== "string" || !toolName) {
        return jsonResponse(400, rpcError(req.id ?? null, -32602, "params.name is required"));
      }
      const tool = this.tools[toolName];
      const hasScopeMapping = Object.hasOwn(this.toolScopeMap, toolName);
      if (!tool || !hasScopeMapping) {
        this.#recordAudit({
          subject,
          method: req.method,
          tool: toolName,
          grantedScopes,
          decision: "deny",
          reason: "unknown_or_unmapped_tool",
          statusCode: 404,
        });
        return jsonResponse(404, rpcError(req.id ?? null, -32601, `Unknown or unmapped tool: ${toolName}`));
      }

      const requiredScopes = this.toolScopeMap[toolName];
      const scopeSet = new Set(grantedScopes);
      const missing = requiredScopes.filter((s) => !scopeSet.has(s));
      if (missing.length > 0) {
        const msg = `Insufficient scope for tool '${toolName}'; missing: ${missing.join(", ")}`;
        this.#recordAudit({
          subject,
          method: req.method,
          tool: toolName,
          requiredScopes,
          grantedScopes,
          decision: "deny",
          reason: "insufficient_scope",
          statusCode: 403,
        });
        return jsonResponse(
          403,
          rpcError(req.id ?? null, -32003, msg, { error: "insufficient_scope", missingScopes: missing }),
          {
            "www-authenticate": this.#bearerChallenge(
              { error: "insufficient_scope" },
              requiredScopes
            ),
          }
        );
      }

      try {
        const data = await tool.handler(req.params?.arguments ?? {}, { subject, scopes: grantedScopes });
        this.#recordAudit({
          subject,
          method: req.method,
          tool: toolName,
          requiredScopes,
          grantedScopes,
          decision: "allow",
          reason: "ok",
          statusCode: 200,
        });
        return jsonResponse(200, {
          jsonrpc: "2.0",
          id: req.id ?? null,
          result: {
            content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data) }],
          },
        });
      } catch (err) {
        this.#recordAudit({
          subject,
          method: req.method,
          tool: toolName,
          requiredScopes,
          grantedScopes,
          decision: "deny",
          reason: `tool_error:${err?.message ?? err}`,
          statusCode: 500,
        });
        return jsonResponse(500, rpcError(req.id ?? null, -32603, err?.message ?? "Internal tool error"));
      }
    }

    this.#recordAudit({
      subject,
      method: req.method,
      grantedScopes,
      decision: "deny",
      reason: "method_not_found",
      statusCode: 404,
    });
    return jsonResponse(404, rpcError(req.id ?? null, -32601, `Method not found: ${req.method}`));
  }
}

export function createGatewayServer({ gateway, maxBodyBytes = MAX_BODY_BYTES } = {}) {
  if (!gateway) throw new TypeError("gateway instance is required");
  const server = http.createServer((req, res) => {
    const chunks = [];
    let size = 0;
    let rejected = false;

    const send = ({ status, headers = {}, body }) => {
      const payload = JSON.stringify(body);
      res.writeHead(status, {
        ...headers,
        "content-type": "application/json; charset=utf-8",
        "content-length": Buffer.byteLength(payload),
      });
      res.end(payload);
    };

    req.on("data", (chunk) => {
      if (rejected) return;
      size += chunk.length;
      if (size > maxBodyBytes) {
        rejected = true;
        send(jsonResponse(413, { error: "payload_too_large", message: `Body exceeds ${maxBodyBytes} bytes` }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", async () => {
      if (rejected) return;
      const response = await gateway.dispatch({
        method: req.method,
        url: req.url,
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString("utf8"),
      });
      send(response);
    });

    req.on("error", () => {});
  });
  server.gateway = gateway;
  return server;
}
