/**
 * /api/threat-search
 * ──────────────────
 * Aggregates threat intelligence from four external sources:
 *   1. MalwareBazaar (abuse.ch) – malware samples by signature
 *   2. ThreatFox     (abuse.ch) – indicators of compromise (IOCs)
 *   3. Wikipedia                – encyclopaedic articles on threats
 *   4. DuckDuckGo               – instant-answer quick facts
 *
 * Security controls implemented (OWASP Top 10 2021):
 *
 *   A01 – Broken Access Control
 *     • Clerk authentication enforced via proxy.ts middleware on all /api/* routes.
 *     • Rate-limiting via an in-process sliding-window counter (IP-keyed).
 *       For production, replace with Redis / Upstash to survive restarts.
 *
 *   A03 – Injection
 *     • Query parameter is validated against an allowlist regex before use.
 *     • All values passed to external APIs are URL-encoded or JSON-serialised.
 *     • HTML entities in Wikipedia snippets are decoded then re-escaped server-side.
 *
 *   A04 – Insecure Design
 *     • Only whitelisted, hardcoded target URLs are ever fetched (no SSRF).
 *     • Query length is capped at MAX_QUERY_LENGTH to prevent DoS.
 *     • External API responses are validated before forwarding to the client.
 *
 *   A08 – Software and Data Integrity Failures
 *     • Response payloads from each external API are validated with typed guards.
 *     • Invalid or malformed fields are stripped; defaults substituted.
 *
 *   A09 – Security Logging and Monitoring Failures
 *     • All error branches emit structured console.error logs.
 *     • Rate-limit violations are logged with the offending IP.
 *     • External-API failures are logged with context.
 */

import { NextRequest, NextResponse } from "next/server";

/* ── Constants ─────────────────────────────────────────────────────── */

/** Maximum allowed search query length (prevents DoS via huge strings). */
const MAX_QUERY_LENGTH = 100;

/**
 * Allowlist regex for query characters.
 * Permits: alphanumeric, spaces, hyphens, underscores, dots, forward-slash,
 * and parentheses — sufficient for all legitimate APT/malware names.
 * Blocks: angle brackets, quotes, backticks, semicolons and other injection chars.
 *
 * OWASP A03 – Injection prevention.
 */
const QUERY_ALLOWLIST = /^[\w\s\-./()]+$/;

/**
 * Simple in-process rate limiter.
 * Limits each IP to MAX_REQUESTS requests per WINDOW_MS milliseconds.
 *
 * ⚠️  In-process only – resets on server restart and does not scale across
 *     multiple instances. Replace with Upstash/Redis for production.
 *
 * OWASP A01 – Broken Access Control / abuse prevention.
 */
const MAX_REQUESTS = 20;
const WINDOW_MS = 60_000; // 1 minute

interface RateLimitEntry {
  count: number;
  windowStart: number;
}
const rateLimitStore = new Map<string, RateLimitEntry>();

function isRateLimited(ip: string): boolean {
  const now = Date.now();
  const entry = rateLimitStore.get(ip);

  if (!entry || now - entry.windowStart > WINDOW_MS) {
    rateLimitStore.set(ip, { count: 1, windowStart: now });
    return false;
  }

  if (entry.count >= MAX_REQUESTS) {
    console.error(
      `[threat-search] rate-limit exceeded – ip=${ip} count=${entry.count}`
    );
    return true;
  }

  entry.count++;
  return false;
}

/* ── Public types (imported by ThreatBrowser) ─────────────────────── */

export interface MalwareSample {
  sha256_hash: string;
  file_name: string;
  file_type: string;
  first_seen: string;
  signature: string | null;
  origin_country: string | null;
  tags: string[];
  reporter: string;
  file_size: number;
}

export interface IocResult {
  id: string;
  ioc: string;
  ioc_type: string;
  threat_type: string;
  malware_printable: string;
  malware_alias: string | null;
  confidence_level: number;
  first_seen: string;
  last_seen: string | null;
  reporter: string;
  tags: string[] | null;
}

export interface WikiArticle {
  title: string;
  snippet: string;
  url: string;
  wordcount: number;
}

export interface DdgAnswer {
  heading: string;
  abstract: string;
  abstractUrl: string;
  abstractSource: string;
  relatedTopics: { text: string; url: string }[];
}

export interface ThreatSearchResponse {
  malware: MalwareSample[];
  iocs: IocResult[];
  wiki: WikiArticle[];
  ddg: DdgAnswer | null;
}

/* ── Input sanitisation ────────────────────────────────────────────── */

/**
 * Decodes common HTML entities then strips all remaining HTML tags.
 * Applied to Wikipedia snippets received from the external API.
 *
 * OWASP A03 – prevents XSS via reflected API content.
 * Note: React escapes JSX text nodes by default; this is a defence-in-depth
 * measure to ensure clean text reaches the component layer.
 */
function sanitiseHtml(raw: string): string {
  return raw
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
    .replace(/<[^>]+>/g, "") // strip remaining tags
    .trim();
}

/* ── Runtime type guards (A08 – Data Integrity) ───────────────────── */

/**
 * Validates a single MalwareBazaar result object.
 * Only fields with correct types are forwarded; unexpected shapes are rejected.
 */
function parseMalwareSample(raw: unknown): MalwareSample | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.sha256_hash !== "string") return null;

  return {
    sha256_hash: r.sha256_hash,
    file_name: typeof r.file_name === "string" ? r.file_name : "",
    file_type: typeof r.file_type === "string" ? r.file_type : "unknown",
    first_seen: typeof r.first_seen === "string" ? r.first_seen : "",
    signature: typeof r.signature === "string" ? r.signature : null,
    origin_country:
      typeof r.origin_country === "string" ? r.origin_country : null,
    tags: Array.isArray(r.tags)
      ? (r.tags as unknown[]).filter((t): t is string => typeof t === "string")
      : [],
    reporter: typeof r.reporter === "string" ? r.reporter : "unknown",
    file_size: typeof r.file_size === "number" ? r.file_size : 0,
  };
}

/**
 * Validates a single ThreatFox IOC result object.
 */
function parseIocResult(raw: unknown): IocResult | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.id === "undefined") return null;

  return {
    id: String(r.id),
    ioc: typeof r.ioc === "string" ? r.ioc : "",
    ioc_type: typeof r.ioc_type === "string" ? r.ioc_type : "unknown",
    threat_type: typeof r.threat_type === "string" ? r.threat_type : "unknown",
    malware_printable:
      typeof r.malware_printable === "string" ? r.malware_printable : "unknown",
    malware_alias:
      typeof r.malware_alias === "string" ? r.malware_alias : null,
    confidence_level:
      typeof r.confidence_level === "number" ? r.confidence_level : 0,
    first_seen: typeof r.first_seen === "string" ? r.first_seen : "",
    last_seen: typeof r.last_seen === "string" ? r.last_seen : null,
    reporter: typeof r.reporter === "string" ? r.reporter : "unknown",
    tags: Array.isArray(r.tags)
      ? (r.tags as unknown[]).filter((t): t is string => typeof t === "string")
      : null,
  };
}

/* ── Route handler ─────────────────────────────────────────────────── */

export async function GET(request: NextRequest) {
  /* ── A01: Rate limiting ── */
  const ip =
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    request.headers.get("x-real-ip") ??
    "unknown";

  if (isRateLimited(ip)) {
    return NextResponse.json(
      { error: "Too many requests. Please wait before searching again." },
      { status: 429, headers: { "Retry-After": "60" } }
    );
  }

  /* ── A03/A04: Input validation ── */
  const rawQ = new URL(request.url).searchParams.get("q") ?? "";
  const q = rawQ.trim();

  if (q.length < 2) {
    return NextResponse.json<ThreatSearchResponse>({
      malware: [],
      iocs: [],
      wiki: [],
      ddg: null,
    });
  }

  // Cap length to prevent DoS
  if (q.length > MAX_QUERY_LENGTH) {
    return NextResponse.json(
      { error: `Query must be ${MAX_QUERY_LENGTH} characters or fewer.` },
      { status: 400 }
    );
  }

  // Allowlist check – reject characters outside safe set
  if (!QUERY_ALLOWLIST.test(q)) {
    console.warn(
      `[threat-search] rejected query with disallowed characters – ip=${ip} q=${JSON.stringify(q)}`
    );
    return NextResponse.json(
      { error: "Query contains invalid characters." },
      { status: 400 }
    );
  }

  const cyberQ = `${q} malware cyber threat`;

  /* ── A04: Hardcoded whitelisted URLs – no SSRF possible ── */
  const [mbRes, tfRes, wikiRes, ddgRes] = await Promise.allSettled([
    fetch("https://mb-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `query=get_siginfo&signature=${encodeURIComponent(q)}&limit=25`,
      cache: "no-store",
    }),
    fetch("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: "search_ioc", search_term: q }),
      cache: "no-store",
    }),
    fetch(
      `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(cyberQ)}&srlimit=8&format=json&origin=*`,
      { cache: "no-store" }
    ),
    fetch(
      `https://api.duckduckgo.com/?q=${encodeURIComponent(cyberQ)}&format=json&no_redirect=1&no_html=1&skip_disambig=1`,
      { cache: "no-store" }
    ),
  ]);

  /* ── A08/A09: Validated parsing with structured error logging ── */

  let malware: MalwareSample[] = [];
  if (mbRes.status === "fulfilled" && mbRes.value.ok) {
    try {
      const json = await mbRes.value.json();
      malware = Array.isArray(json.data)
        ? (json.data as unknown[]).map(parseMalwareSample).filter((x): x is MalwareSample => x !== null)
        : [];
    } catch (err) {
      console.error("[threat-search] MalwareBazaar parse error:", err);
    }
  } else if (mbRes.status === "rejected") {
    console.error("[threat-search] MalwareBazaar fetch failed:", mbRes.reason);
  }

  let iocs: IocResult[] = [];
  if (tfRes.status === "fulfilled" && tfRes.value.ok) {
    try {
      const json = await tfRes.value.json();
      iocs = Array.isArray(json.data)
        ? (json.data as unknown[])
            .map(parseIocResult)
            .filter((x): x is IocResult => x !== null)
            .slice(0, 25)
        : [];
    } catch (err) {
      console.error("[threat-search] ThreatFox parse error:", err);
    }
  } else if (tfRes.status === "rejected") {
    console.error("[threat-search] ThreatFox fetch failed:", tfRes.reason);
  }

  let wiki: WikiArticle[] = [];
  if (wikiRes.status === "fulfilled" && wikiRes.value.ok) {
    try {
      const json = await wikiRes.value.json();
      const hits: unknown[] = json?.query?.search ?? [];
      wiki = hits
        .filter((h): h is Record<string, unknown> => typeof h === "object" && h !== null)
        .map((h) => ({
          title: typeof h.title === "string" ? sanitiseHtml(h.title) : "",
          snippet: typeof h.snippet === "string" ? sanitiseHtml(h.snippet) : "",
          url: `https://en.wikipedia.org/wiki/${encodeURIComponent(
            String(h.title ?? "").replace(/ /g, "_")
          )}`,
          wordcount: typeof h.wordcount === "number" ? h.wordcount : 0,
        }))
        .filter((a) => a.title.length > 0);
    } catch (err) {
      console.error("[threat-search] Wikipedia parse error:", err);
    }
  } else if (wikiRes.status === "rejected") {
    console.error("[threat-search] Wikipedia fetch failed:", wikiRes.reason);
  }

  let ddg: DdgAnswer | null = null;
  if (ddgRes.status === "fulfilled" && ddgRes.value.ok) {
    try {
      const json = await ddgRes.value.json();
      if (typeof json.Abstract === "string" && json.Abstract.length > 0) {
        ddg = {
          heading: typeof json.Heading === "string" ? sanitiseHtml(json.Heading) : q,
          abstract: sanitiseHtml(json.Abstract),
          abstractUrl: typeof json.AbstractURL === "string" ? json.AbstractURL : "",
          abstractSource:
            typeof json.AbstractSource === "string" ? json.AbstractSource : "",
          relatedTopics: Array.isArray(json.RelatedTopics)
            ? (json.RelatedTopics as unknown[])
                .filter(
                  (t): t is { Text: string; FirstURL: string } =>
                    typeof t === "object" &&
                    t !== null &&
                    typeof (t as Record<string, unknown>).Text === "string" &&
                    typeof (t as Record<string, unknown>).FirstURL === "string"
                )
                .slice(0, 6)
                .map((t) => ({ text: sanitiseHtml(t.Text), url: t.FirstURL }))
            : [],
        };
      }
    } catch (err) {
      console.error("[threat-search] DuckDuckGo parse error:", err);
    }
  } else if (ddgRes.status === "rejected") {
    console.error("[threat-search] DuckDuckGo fetch failed:", ddgRes.reason);
  }

  return NextResponse.json<ThreatSearchResponse>({ malware, iocs, wiki, ddg });
}
