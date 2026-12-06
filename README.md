# mcp-oauth-gateway

[![CI](https://github.com/kishore2797/mcp-oauth-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/kishore2797/mcp-oauth-gateway/actions/workflows/ci.yml)

Zero-dependency **Node.js 24+** **OAuth 2.1 (PKCE S256)** & **HMAC-SHA256 JWT** authorization gateway in front of an **MCP JSON-RPC 2.0** endpoint, featuring `exp`/`aud`/`iss`/`scope` verification, per-tool scope enforcement, RFC 9728 resource metadata, and structured audit logging.

---

### Architecture

```mermaid
flowchart LR
    Client["MCP Client"] -->|"1. PKCE S256 Auth + Code Exchange"| Auth["OAuthAuthorizationServer\n(/oauth/authorize · /oauth/token)"]
    Auth -->|"2. HS256 Bearer JWT (iss, aud, exp, scope)"| Client
    Client -->|"3. POST /mcp + Bearer JWT"| GW["McpOAuthGateway"]
    GW --> Verify["verifyJwt()\n(HS256 · timingSafeEqual · exp · aud · iss)"]
    Verify -- "Invalid / Expired" --> E401["401 Unauthorized + WWW-Authenticate"]
    Verify -- Valid --> Scope["Per-Tool Scope Check\n(toolScopeMap fail-closed)"]
    Scope -- "Missing scope" --> E403["403 insufficient_scope"]
    Scope -- Authorized --> Tool["Execute MCP Tool"]
    GW --> Audit[("Audit Log\n(allow/deny, subject, tool, never raw JWT)")]
```

---

### Quick Start

```js
import { McpOAuthGateway, OAuthAuthorizationServer, generatePkceChallenge } from "./src/index.mjs";

const secret = process.env.JWT_SECRET;
const oauthServer = new OAuthAuthorizationServer({
  issuer: "https://auth.example",
  defaultAudience: "mcp://docs-gateway",
  jwtSecret: secret,
}).registerClient({
  clientId: "cli-agent",
  redirectUris: ["http://127.0.0.1/callback"],
  allowedScopes: ["mcp:read", "mcp:write", "mcp:admin"],
});

const gateway = new McpOAuthGateway({
  oauthServer,
  jwtSecret: secret,
  expectedIssuer: "https://auth.example",
  expectedAudience: "mcp://docs-gateway",
  toolScopeMap: {
    search_docs: ["mcp:read"],
    write_note: ["mcp:write"],
  },
  tools: {
    search_docs: { handler: async ({ q }) => ({ matches: [q] }) },
    write_note: { handler: async ({ note }) => ({ saved: note }) },
  },
});
```

### Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Readiness check (`{ "status": "ok" }`) |
| `GET` | `/.well-known/oauth-protected-resource` | RFC 9728 OAuth protected resource metadata |
| `POST` | `/oauth/authorize` | Issues single-use OAuth 2.1 `S256` PKCE authorization code |
| `POST` | `/oauth/token` | Verifies `code_verifier` and mints HS256 Bearer JWT |
| `POST` | `/mcp` | Bearer-protected MCP JSON-RPC (`initialize`, `tools/list`, `tools/call`) |
| `GET` | `/v1/audit` | Scope-protected (`mcp:admin`) audit log of allow/deny decisions |

### Run Tests (offline, zero dependencies)

```bash
npm test
```

---

*Built by [Kishore K](https://kishore2797.github.io) · [GitHub](https://github.com/kishore2797) · `kishorek1127@gmail.com`*
