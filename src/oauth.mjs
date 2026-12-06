import crypto from "node:crypto";

const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

export function b64urlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), "utf8");
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function b64urlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str)) {
    throw new Error("Invalid base64url string");
  }
  const padLen = (4 - (str.length % 4)) % 4;
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  return Buffer.from(padded, "base64");
}

export function generatePkceChallenge(verifier) {
  if (typeof verifier !== "string" || !PKCE_VERIFIER_RE.test(verifier)) {
    throw new RangeError("PKCE code_verifier must be 43-128 unreserved characters ([A-Za-z0-9-._~])");
  }
  const digest = crypto.createHash("sha256").update(verifier, "ascii").digest();
  return b64urlEncode(digest);
}

export function verifyPkceS256(verifier, expectedChallenge) {
  if (typeof verifier !== "string" || !PKCE_VERIFIER_RE.test(verifier) || typeof expectedChallenge !== "string") {
    return false;
  }
  const computed = generatePkceChallenge(verifier);
  const a = Buffer.from(computed, "utf8");
  const b = Buffer.from(expectedChallenge, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function signJwt(
  payload,
  secret,
  { issuer, audience, subject, expiresInSeconds = 300, clock = () => Date.now() } = {}
) {
  if (!secret || typeof secret !== "string") {
    throw new TypeError("JWT secret must be a non-empty string");
  }
  const nowSec = Math.floor(clock() / 1000);
  const claims = {
    ...payload,
    ...(issuer !== undefined ? { iss: issuer } : {}),
    ...(audience !== undefined ? { aud: audience } : {}),
    ...(subject !== undefined ? { sub: subject } : {}),
    iat: payload?.iat ?? nowSec,
    exp: payload?.exp ?? nowSec + expiresInSeconds,
    jti: payload?.jti ?? crypto.randomUUID(),
  };

  const headerB64 = b64urlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadB64 = b64urlEncode(JSON.stringify(claims));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac("sha256", secret).update(signingInput).digest();
  return `${signingInput}.${b64urlEncode(sig)}`;
}

export function parseScopes(scopeClaim) {
  if (Array.isArray(scopeClaim)) {
    return [...new Set(scopeClaim.map((s) => String(s).trim()).filter(Boolean))];
  }
  if (typeof scopeClaim === "string") {
    return [...new Set(scopeClaim.split(/\s+/).map((s) => s.trim()).filter(Boolean))];
  }
  return [];
}

export function verifyJwt(
  token,
  secret,
  { expectedIssuer, expectedAudience, requiredScopes = [], clock = () => Date.now() } = {}
) {
  if (typeof token !== "string" || !token.trim()) {
    return { valid: false, status: 401, error: "invalid_token", message: "Missing bearer token" };
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { valid: false, status: 401, error: "invalid_token", message: "Malformed JWT structure" };
  }

  let header;
  let claims;
  let providedSig;
  try {
    header = JSON.parse(b64urlDecode(parts[0]).toString("utf8"));
    claims = JSON.parse(b64urlDecode(parts[1]).toString("utf8"));
    providedSig = b64urlDecode(parts[2]);
  } catch {
    return { valid: false, status: 401, error: "invalid_token", message: "Malformed JWT encoding" };
  }

  if (!header || header.alg !== "HS256") {
    return { valid: false, status: 401, error: "invalid_token", message: "Unsupported or missing JWT algorithm" };
  }

  const expectedSig = crypto.createHmac("sha256", secret).update(`${parts[0]}.${parts[1]}`).digest();
  if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
    return { valid: false, status: 401, error: "invalid_token", message: "Invalid JWT signature" };
  }

  const nowSec = Math.floor(clock() / 1000);
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || nowSec >= claims.exp) {
    return { valid: false, status: 401, error: "invalid_token", message: "JWT has expired" };
  }
  if (claims.nbf !== undefined && (typeof claims.nbf !== "number" || nowSec < claims.nbf)) {
    return { valid: false, status: 401, error: "invalid_token", message: "JWT is not yet valid" };
  }

  if (expectedIssuer !== undefined && claims.iss !== expectedIssuer) {
    return { valid: false, status: 401, error: "invalid_token", message: "Invalid JWT issuer" };
  }

  if (expectedAudience !== undefined) {
    const audList = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audList.includes(expectedAudience)) {
      return { valid: false, status: 401, error: "invalid_token", message: "Invalid JWT audience" };
    }
  }

  const scopes = parseScopes(claims.scope);
  const scopeSet = new Set(scopes);
  const missingScopes = requiredScopes.filter((s) => !scopeSet.has(s));
  if (missingScopes.length > 0) {
    return {
      valid: false,
      status: 403,
      error: "insufficient_scope",
      message: `Missing required scope(s): ${missingScopes.join(", ")}`,
      missingScopes,
      claims,
      scopes,
    };
  }

  return { valid: true, claims, scopes };
}

export class OAuthAuthorizationServer {
  constructor({
    issuer = "https://auth.local",
    defaultAudience = "mcp://gateway",
    jwtSecret,
    codeTtlMs = 60_000,
    tokenTtlSeconds = 300,
    clock = () => Date.now(),
  } = {}) {
    if (!jwtSecret || typeof jwtSecret !== "string") {
      throw new TypeError("jwtSecret must be a non-empty string");
    }
    this.issuer = issuer;
    this.defaultAudience = defaultAudience;
    this.jwtSecret = jwtSecret;
    this.codeTtlMs = codeTtlMs;
    this.tokenTtlSeconds = tokenTtlSeconds;
    this.clock = clock;
    this.clients = new Map();
    this.codes = new Map();
  }

  registerClient({ clientId, redirectUris = [], allowedScopes = [] }) {
    if (!clientId || typeof clientId !== "string") {
      throw new TypeError("clientId must be a non-empty string");
    }
    this.clients.set(clientId, {
      clientId,
      redirectUris: new Set(redirectUris),
      allowedScopes: new Set(allowedScopes),
    });
    return this;
  }

  authorize({
    clientId,
    redirectUri,
    scope = "",
    codeChallenge,
    codeChallengeMethod = "S256",
    subject = "anonymous",
    resource,
  }) {
    const client = this.clients.get(clientId);
    if (!client) {
      return { ok: false, status: 400, error: "invalid_client", message: "Unknown client_id" };
    }
    if (!client.redirectUris.has(redirectUri)) {
      return { ok: false, status: 400, error: "invalid_request", message: "Unregistered redirect_uri" };
    }
    if (codeChallengeMethod !== "S256") {
      return {
        ok: false,
        status: 400,
        error: "invalid_request",
        message: "OAuth 2.1 requires code_challenge_method=S256",
      };
    }
    if (typeof codeChallenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) {
      return { ok: false, status: 400, error: "invalid_request", message: "Invalid S256 code_challenge" };
    }

    const requestedScopes = parseScopes(scope);
    if (client.allowedScopes.size > 0) {
      const disallowed = requestedScopes.filter((s) => !client.allowedScopes.has(s));
      if (disallowed.length > 0) {
        return {
          ok: false,
          status: 400,
          error: "invalid_scope",
          message: `Disallowed scope(s): ${disallowed.join(", ")}`,
        };
      }
    }

    const code = b64urlEncode(crypto.randomBytes(24));
    this.codes.set(code, {
      clientId,
      redirectUri,
      scopes: requestedScopes,
      codeChallenge,
      subject,
      audience: resource || this.defaultAudience,
      expiresAt: this.clock() + this.codeTtlMs,
      used: false,
    });

    return { ok: true, code, expiresIn: Math.floor(this.codeTtlMs / 1000) };
  }

  exchangeCode({ code, clientId, redirectUri, codeVerifier }) {
    const record = this.codes.get(code);
    if (!record) {
      return { ok: false, status: 400, error: "invalid_grant", message: "Unknown authorization code" };
    }
    if (record.used) {
      this.codes.delete(code);
      return { ok: false, status: 400, error: "invalid_grant", message: "Authorization code already used" };
    }
    if (this.clock() >= record.expiresAt) {
      this.codes.delete(code);
      return { ok: false, status: 400, error: "invalid_grant", message: "Authorization code expired" };
    }
    if (record.clientId !== clientId || record.redirectUri !== redirectUri) {
      return { ok: false, status: 400, error: "invalid_grant", message: "Client or redirect_uri mismatch" };
    }
    if (!verifyPkceS256(codeVerifier, record.codeChallenge)) {
      return { ok: false, status: 400, error: "invalid_grant", message: "PKCE code_verifier verification failed" };
    }

    record.used = true;
    const scopeStr = record.scopes.join(" ");
    const accessToken = signJwt(
      { scope: scopeStr, client_id: clientId },
      this.jwtSecret,
      {
        issuer: this.issuer,
        audience: record.audience,
        subject: record.subject,
        expiresInSeconds: this.tokenTtlSeconds,
        clock: this.clock,
      }
    );

    return {
      ok: true,
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: this.tokenTtlSeconds,
      scope: scopeStr,
    };
  }
}
