# Security Documentation

**Project:** Global Threat Intelligence Dashboard
**Author:** Gino Luciano Rojo — [LinkedIn](https://www.linkedin.com/in/gino-luciano-rojo/)
**Standard:** OWASP Top 10 (2021)
**Last reviewed:** 2026-02-22

---

## Table of Contents

1. [Security Architecture Overview](#1-security-architecture-overview)
2. [OWASP Top 10 Coverage](#2-owasp-top-10-coverage)
   - [A01 — Broken Access Control](#a01--broken-access-control)
   - [A02 — Cryptographic Failures](#a02--cryptographic-failures)
   - [A03 — Injection](#a03--injection)
   - [A04 — Insecure Design](#a04--insecure-design)
   - [A05 — Security Misconfiguration](#a05--security-misconfiguration)
   - [A06 — Vulnerable and Outdated Components](#a06--vulnerable-and-outdated-components)
   - [A07 — Identification and Authentication Failures](#a07--identification-and-authentication-failures)
   - [A08 — Software and Data Integrity Failures](#a08--software-and-data-integrity-failures)
   - [A09 — Security Logging and Monitoring Failures](#a09--security-logging-and-monitoring-failures)
   - [A10 — Server-Side Request Forgery (SSRF)](#a10--server-side-request-forgery-ssrf)
3. [Security Headers Reference](#3-security-headers-reference)
4. [API Route Security](#4-api-route-security)
5. [Database Security](#5-database-security)
6. [Dependency Security](#6-dependency-security)
7. [Known Residual Risks](#7-known-residual-risks)
8. [Reporting Vulnerabilities](#8-reporting-vulnerabilities)

---

## 1. Security Architecture Overview

```
Browser
  │
  │  HTTPS (HSTS enforced)
  ▼
Next.js 16 App Router
  ├── proxy.ts (Clerk middleware — authenticates every request)
  ├── next.config.ts (Security headers on every response)
  │
  ├── /app/page.tsx              (Dashboard — Server Component)
  ├── /app/threat-search/        (Threat Browser — Client + Server)
  │     └── ThreatBrowser.tsx   (Client — validated fetch to own API)
  │
  └── /app/api/threat-search/route.ts   (Server — rate-limited, validated)
        │
        ├── MalwareBazaar API (abuse.ch)  — malware samples
        ├── ThreatFox API     (abuse.ch)  — indicators of compromise
        ├── Wikipedia API                 — encyclopaedic articles
        └── DuckDuckGo API               — instant answers

Neon (PostgreSQL via @neondatabase/serverless)
  └── TLS-encrypted connection via DATABASE_URL (env var, never committed)
```

---

## 2. OWASP Top 10 Coverage

### A01 — Broken Access Control

**Risk:** Unauthenticated access to API endpoints; absence of rate limiting enabling abuse.

**Controls implemented:**

| Control | Location | Description |
|---|---|---|
| Authentication middleware | `proxy.ts` | Clerk's `clerkMiddleware()` runs on **every** request (pages and `/api/*`). Unauthenticated requests are redirected to the Clerk sign-in flow before reaching any route handler. |
| Rate limiting | `app/api/threat-search/route.ts` | Sliding-window counter: **20 requests per IP per 60 seconds**. Returns HTTP 429 with `Retry-After: 60` on violation. Violations are logged with IP address. |
| Input length cap | `app/api/threat-search/route.ts` | Query parameter capped at **100 characters**. Requests with longer queries are rejected with HTTP 400. |

**Residual risk:** The in-process rate limiter resets on server restart and does not scale across multiple instances. See [Known Residual Risks](#7-known-residual-risks).

---

### A02 — Cryptographic Failures

**Risk:** Sensitive credentials or data exposed in code, logs, or over unencrypted connections.

**Controls implemented:**

| Control | Location | Description |
|---|---|---|
| Environment variables | `.env` (gitignored) | `DATABASE_URL` (Neon connection string with credentials) is stored exclusively in `.env`. The file is covered by `.gitignore` via the `.env*` pattern and is **never committed**. |
| HSTS header | `next.config.ts` | `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` enforces HTTPS for 2 years on all subdomains. Browsers will refuse HTTP connections after the first HTTPS visit. |
| TLS to Neon | `src/db/index.ts` | Neon serverless driver connects over TLS by default (`sslmode=require` in the connection string). |
| No secrets in source | All files | No API keys, passwords, or tokens are hardcoded. All external APIs used (MalwareBazaar, ThreatFox, Wikipedia, DuckDuckGo) are public and require no authentication. |
| Source map suppression | `next.config.ts` | `productionBrowserSourceMaps: false` prevents internal code from being exposed via `.js.map` files in production. |

**What to check before deploying:**
- Confirm `.env` is not tracked: `git ls-files .env` should return nothing.
- Rotate `DATABASE_URL` if it has been accidentally logged or shared.

---

### A03 — Injection

**Risk:** User-supplied input used in SQL queries, HTML templates, or external API calls without sanitisation.

**Controls implemented:**

| Control | Location | Description |
|---|---|---|
| Query allowlist regex | `app/api/threat-search/route.ts` | Input is validated against `/^[\w\s\-./()]+$/`. Any character outside this set (angle brackets, quotes, backticks, semicolons) causes an immediate HTTP 400 rejection. This prevents injection payloads from reaching external APIs. |
| URL encoding | `app/api/threat-search/route.ts` | All user input passed to external URLs uses `encodeURIComponent()`. JSON-body parameters use `JSON.stringify()`. Neither allows header or parameter injection. |
| HTML sanitisation | `app/api/threat-search/route.ts` (`sanitiseHtml`) | Wikipedia API snippets are processed server-side: HTML entities decoded, then all remaining tags stripped with a regex. Clean plain-text is forwarded to the client. |
| React JSX escaping | All `.tsx` files | React's JSX renderer escapes all string interpolations by default (`{variable}`). No `dangerouslySetInnerHTML` is used anywhere in the codebase. |
| No raw SQL | `src/db/` | All database access uses Drizzle ORM's parameterised query builder. Raw SQL strings are never constructed from user input. |

---

### A04 — Insecure Design

**Risk:** Architectural flaws that enable SSRF, uncontrolled resource consumption, or logic bypass.

**Controls implemented:**

| Control | Location | Description |
|---|---|---|
| Hardcoded fetch targets (anti-SSRF) | `app/api/threat-search/route.ts` | The four external URLs are **constants in source code**. User input is only used as a query parameter body value — never as a URL. There is no way for a user to redirect fetches to an internal network address. |
| Input length cap (anti-DoS) | `app/api/threat-search/route.ts` | Prevents large queries from generating oversized API requests or large responses. |
| `Promise.allSettled` isolation | `app/api/threat-search/route.ts` | Each of the four external API calls is independent. A failure in one does not crash the others; partial results are returned. This prevents cascading failures. |
| No user-controlled redirects | All routes | No route reads a `redirect` or `returnUrl` parameter from user input. |

---

### A05 — Security Misconfiguration

**Risk:** Missing HTTP security headers; information disclosure; permissive defaults.

**Controls implemented in `next.config.ts`:**

| Header | Value | Mitigates |
|---|---|---|
| `Content-Security-Policy` | See [§3](#3-security-headers-reference) | XSS, data injection, clickjacking |
| `X-Frame-Options` | `DENY` | Clickjacking (legacy browsers) |
| `X-Content-Type-Options` | `nosniff` | MIME-type sniffing attacks |
| `Strict-Transport-Security` | `max-age=63072000; includeSubDomains; preload` | SSL stripping, MITM |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Referrer leakage |
| `Permissions-Policy` | Camera, mic, geolocation, FLoC all disabled | Feature abuse post-XSS |
| `X-DNS-Prefetch-Control` | `off` | DNS-based information leakage |
| `X-XSS-Protection` | `1; mode=block` | Legacy XSS filter (IE/old Chrome) |

---

### A06 — Vulnerable and Outdated Components

**Risk:** Known CVEs in npm dependencies.

**Controls implemented:**

| Control | Description |
|---|---|
| Caret (`^`) versions in `package.json` | Allows automatic patch and minor updates (`^6.38.1` → any `6.x.x ≥ 6.38.1`). Run `npm update` regularly. |
| `npm audit` | Run `npm audit` before every deployment. Fix or document all HIGH/CRITICAL findings. |
| Clerk updates | Clerk releases security patches frequently. Monitor [clerk.com/changelog](https://clerk.com/changelog) and `npm outdated @clerk/nextjs`. |

**Recommended CI step:**
```bash
npm audit --audit-level=high
```
Fail the build on HIGH or CRITICAL vulnerabilities.

---

### A07 — Identification and Authentication Failures

**Risk:** Unauthenticated access to protected resources; session weaknesses.

**Controls implemented:**

| Control | Location | Description |
|---|---|---|
| Clerk authentication | `proxy.ts` | `clerkMiddleware()` intercepts every HTTP request before it reaches any route handler. Unauthenticated users are redirected to sign-in. The matcher covers all pages and `/api/*` routes. |
| Keyless mode warning | — | Clerk runs in "keyless" mode (no explicit API keys) in development. Set `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` and `CLERK_SECRET_KEY` in `.env` for production to disable keyless mode and enable full session management. |

**Production checklist:**
- [ ] Set `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` in production environment.
- [ ] Set `CLERK_SECRET_KEY` in production environment.
- [ ] Enable Clerk's bot-protection features in the Clerk dashboard.

---

### A08 — Software and Data Integrity Failures

**Risk:** Untrusted data from external APIs processed without validation, causing type errors or data corruption.

**Controls implemented:**

| Control | Location | Description |
|---|---|---|
| `parseMalwareSample()` type guard | `app/api/threat-search/route.ts` | Validates every field of every MalwareBazaar result. Fields with wrong types are replaced with safe defaults. Entries without a `sha256_hash` string are dropped entirely. |
| `parseIocResult()` type guard | `app/api/threat-search/route.ts` | Same pattern for ThreatFox IOC results. |
| Wikipedia result validation | `app/api/threat-search/route.ts` | Each search hit is checked for object type before field access. Missing fields use empty-string defaults. |
| DuckDuckGo validation | `app/api/threat-search/route.ts` | `Abstract` string presence is verified before constructing the response. `RelatedTopics` entries are individually type-checked. |
| TypeScript strict mode | `tsconfig.json` | Strict type checking is enabled project-wide, catching type mismatches at compile time. |

---

### A09 — Security Logging and Monitoring Failures

**Risk:** Security events (failed requests, errors, attacks) going undetected.

**Controls implemented:**

| Control | Location | Description |
|---|---|---|
| Rate-limit violation logging | `app/api/threat-search/route.ts` | `console.error` with IP address and request count on every rate-limit hit. |
| Input rejection logging | `app/api/threat-search/route.ts` | `console.warn` with IP and sanitised query string when allowlist validation fails. |
| External API error logging | `app/api/threat-search/route.ts` | Each of the four `Promise.allSettled` branches logs failures with `console.error` and context. |
| Client-side error display | `app/threat-search/ThreatBrowser.tsx` | Network errors and HTTP error codes (400, 429) surface a visible red banner to the user instead of silently returning empty results. |
| Client-side error logging | `app/threat-search/ThreatBrowser.tsx` | `console.error` emitted on catch with full error object for browser devtools and any log-forwarding infrastructure. |

**Recommended production upgrade:**
Replace `console.*` calls with a structured logging library (e.g. `pino`) and forward logs to a SIEM or log aggregation service (Datadog, Grafana Loki, Sentry).

---

### A10 — Server-Side Request Forgery (SSRF)

**Risk:** Attacker manipulates the server into making requests to internal or arbitrary external URLs.

**Controls implemented:**

| Control | Location | Description |
|---|---|---|
| Hardcoded URL whitelist | `app/api/threat-search/route.ts` | The four `fetch()` calls use URL strings that are **compile-time constants**. User input is only embedded as an encoded query parameter or JSON body value — never as part of the URL scheme, host, or path. An attacker cannot redirect fetches to `http://169.254.169.254/` (AWS metadata) or any internal network address. |
| No dynamic URL construction | All server files | No route constructs a fetch URL from user-supplied host, path, or scheme components. |

---

## 3. Security Headers Reference

Full CSP value (as set in `next.config.ts`):

```
Content-Security-Policy:
  default-src 'self';
  script-src 'self' 'unsafe-inline' 'unsafe-eval';
  style-src 'self' 'unsafe-inline';
  img-src 'self' data: https:;
  font-src 'self' https://fonts.gstatic.com;
  connect-src 'self'
    https://mb-api.abuse.ch
    https://threatfox-api.abuse.ch
    https://en.wikipedia.org
    https://api.duckduckgo.com
    https://clerk.*.lcl.dev
    https://*.clerk.accounts.dev;
  frame-src 'none';
  frame-ancestors 'none';
  object-src 'none';
  base-uri 'self';
  form-action 'self';
  upgrade-insecure-requests
```

> **Note on `'unsafe-inline'` and `'unsafe-eval'`:** These are required by the current Tailwind CSS v4 + Next.js 16 stack. To eliminate them, adopt Next.js nonce-based CSP (see [Next.js CSP docs](https://nextjs.org/docs/app/building-your-application/configuring/content-security-policy)) in a future hardening iteration.

---

## 4. API Route Security

**Endpoint:** `GET /api/threat-search?q=<query>`

```
Request validation pipeline:
  1. Clerk middleware (proxy.ts)    → reject if unauthenticated
  2. Rate limiter                   → reject if > 20 req/min/IP  (HTTP 429)
  3. Length check (q.length > 100)  → reject                     (HTTP 400)
  4. Allowlist regex check          → reject on invalid chars     (HTTP 400)
  5. encodeURIComponent / JSON.stringify → safe serialisation
  6. Promise.allSettled              → isolated parallel fetches
  7. Type guards                     → validated response parsing
  8. sanitiseHtml                    → clean text forwarded to client
```

**Rate limiting parameters:**

| Parameter | Value | Notes |
|---|---|---|
| `MAX_REQUESTS` | 20 | Requests allowed per window |
| `WINDOW_MS` | 60 000 ms | Sliding window duration |
| Store | In-process `Map` | Replace with Redis for multi-instance deployments |

---

## 5. Database Security

| Control | Detail |
|---|---|
| Connection string | Stored in `.env` (gitignored). Pattern `.env*` in `.gitignore` covers all variants. |
| TLS | `sslmode=require&channel_binding=require` in connection string. |
| ORM | Drizzle ORM uses parameterised queries exclusively. No raw SQL from user input. |
| Least privilege | Use a Neon role with only the permissions required (SELECT/INSERT/UPDATE on application tables; no DDL in production). |
| Schema separation | `drizzle.config.ts` is a dev-only file. It must not be deployed to production with live credentials. |

---

## 6. Dependency Security

Run before every release:

```bash
# Audit for known CVEs
npm audit --audit-level=high

# Check for outdated packages
npm outdated

# Update patch and minor versions
npm update
```

Key dependencies and their security relevance:

| Package | Role | Security notes |
|---|---|---|
| `@clerk/nextjs` | Authentication | Monitor Clerk security advisories. Keep updated. |
| `next` | Framework | Keep on latest stable; Next.js patches SSRF/path-traversal CVEs regularly. |
| `drizzle-orm` | ORM | Parameterised queries; low direct attack surface. |
| `@neondatabase/serverless` | DB driver | TLS enforced; no additional surface. |

---

## 7. Known Residual Risks

| Risk | Severity | Mitigation path |
|---|---|---|
| In-process rate limiter does not survive restarts or scale across instances | Medium | Replace `rateLimitStore` Map with Upstash Redis or similar for production. |
| CSP allows `'unsafe-inline'` and `'unsafe-eval'` | Medium | Adopt nonce-based CSP with Next.js 16's built-in support. Requires refactoring Tailwind inline styles. |
| Clerk running in keyless mode (dev) | Medium | Set `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY` and `CLERK_SECRET_KEY` before production deploy. |
| No persistent server-side logging | Medium | Integrate Pino + Sentry or Datadog for production observability. |
| Wikipedia/DDG content not audited for accuracy | Low | Data is clearly labelled as external; no application logic depends on its correctness. |

---

## 8. Reporting Vulnerabilities

To report a security vulnerability in this project, please contact:

**Gino Luciano Rojo**
LinkedIn: https://www.linkedin.com/in/gino-luciano-rojo/

Please do **not** open public GitHub issues for security vulnerabilities. Provide:
1. A description of the vulnerability and affected component.
2. Steps to reproduce.
3. Potential impact assessment.
4. (Optional) suggested fix.

We aim to acknowledge reports within 48 hours and resolve confirmed vulnerabilities within 14 days.
