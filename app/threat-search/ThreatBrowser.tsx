"use client";

import { useState, useRef, useEffect, KeyboardEvent } from "react";
import MatrixRain from "@/app/components/MatrixRain";
import { APT_GROUPS, type AptGroup } from "@/app/lib/aptGroups";
import type {
  ThreatSearchResponse,
  MalwareSample,
  IocResult,
  WikiArticle,
  DdgAnswer,
} from "@/app/api/threat-search/route";

/* ── colour helpers ──────────────────────────────── */
type Severity = "critical" | "high" | "medium" | "low";

const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#e60000",
  high: "#ff6600",
  medium: "#f5d20a",
  low: "#00ff41",
};

const GLOW: Record<Severity, string> = {
  critical: "0 0 8px #e60000, 0 0 18px rgba(230,0,0,.35)",
  high: "0 0 8px #ff6600, 0 0 18px rgba(255,102,0,.35)",
  medium: "0 0 8px #f5d20a, 0 0 18px rgba(245,210,10,.35)",
  low: "0 0 8px #00ff41, 0 0 18px rgba(0,255,65,.35)",
};

function SevBadge({ sev }: { sev: Severity }) {
  return (
    <span
      style={{ color: SEVERITY_COLOR[sev], border: `1px solid ${SEVERITY_COLOR[sev]}` }}
      className="px-1.5 py-0.5 text-[10px] font-mono rounded uppercase"
    >
      {sev}
    </span>
  );
}

function countryFlag(code: string | null) {
  if (!code || code.length !== 2) return "🌐";
  return code
    .toUpperCase()
    .replace(/./g, (c) => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65));
}

/* ── Decorative corner overlays ─────────────────── */
function CornerDecor() {
  return (
    <>
      {/* top-left — Cyrillic */}
      <div
        className="fixed top-4 left-4 z-[2] pointer-events-none font-mono leading-5 select-none"
        style={{ fontSize: 10, color: "#e60000", opacity: 0.09 }}
      >
        ВЗЛОМ СИСТЕМЫ<br />
        НЕСАНКЦИОНИРОВАННЫЙ<br />
        ДОСТУП АКТИВЕН<br />
        ███████████████<br />
        ОПЕРАЦИЯ: ПРИЗРАК
      </div>

      {/* top-right — Portuguese */}
      <div
        className="fixed top-4 right-4 z-[2] pointer-events-none font-mono leading-5 text-right select-none"
        style={{ fontSize: 10, color: "#f5d20a", opacity: 0.09 }}
      >
        SISTEMA COMPROMETIDO<br />
        AMEAÇA DETECTADA<br />
        VIGILÂNCIA GLOBAL<br />
        ████████████████<br />
        OPERAÇÃO: SOMBRA
      </div>

      {/* bottom-left — mixed */}
      <div
        className="fixed bottom-16 left-4 z-[2] pointer-events-none font-mono leading-5 select-none"
        style={{ fontSize: 10, color: "#e60000", opacity: 0.08 }}
      >
        ДОСТУП ЗАПРЕЩЕН<br />
        СИСТЕМА БОЕВОЙ<br />
        ТРЕВОГИ АКТИВНА<br />
        0xDEADBEEF
      </div>

      {/* bottom-right — Portuguese */}
      <div
        className="fixed bottom-16 right-4 z-[2] pointer-events-none font-mono leading-5 text-right select-none"
        style={{ fontSize: 10, color: "#009c3b", opacity: 0.08 }}
      >
        ACESSO NEGADO<br />
        INTRUSÃO DETECTADA<br />
        RASTREAMENTO ATIVO<br />
        0xCAFEBABE
      </div>

      {/* centre watermark */}
      <div
        className="fixed inset-0 z-[2] flex items-center justify-center pointer-events-none select-none"
        style={{ opacity: 0.03 }}
      >
        <span
          className="font-mono font-black text-green-400 uppercase tracking-[0.5em]"
          style={{ fontSize: 72 }}
        >
          CLASSIFIED
        </span>
      </div>
    </>
  );
}

/* ── Scanlines + vignette overlays ─────────────── */
function Overlays() {
  return (
    <>
      {/* scanlines */}
      <div
        className="fixed inset-0 z-[3] pointer-events-none"
        style={{
          background:
            "repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.06) 2px,rgba(0,0,0,.06) 4px)",
        }}
      />
      {/* vignette */}
      <div
        className="fixed inset-0 z-[3] pointer-events-none"
        style={{
          background:
            "radial-gradient(ellipse at center,transparent 45%,rgba(0,0,0,.88) 100%)",
        }}
      />
      {/* moving scan beam */}
      <div
        className="fixed left-0 w-full h-[3px] z-[4] pointer-events-none"
        style={{
          background:
            "linear-gradient(to right,transparent,rgba(0,255,65,.08),rgba(0,255,65,.3),rgba(0,255,65,.08),transparent)",
          animation: "scan-line 10s linear infinite",
          top: 0,
        }}
      />
    </>
  );
}

/* ── Malware results tab ──────────────────────── */
function MalwarePanel({ items }: { items: MalwareSample[] }) {
  if (!items.length)
    return (
      <p className="text-center text-green-800 py-16 font-mono text-sm">
        {">"} NO SIGNATURES MATCHED — TRY: EMOTET · REDLINE · FORMBOOK · COBALT
      </p>
    );

  return (
    <div className="overflow-x-auto" style={{ animation: "fade-in-up .35s ease-out" }}>
      <table className="w-full text-xs font-mono">
        <thead>
          <tr
            className="uppercase tracking-widest text-left"
            style={{ color: "#009c3b", borderBottom: "1px solid #003b00" }}
          >
            <th className="px-3 py-2">Signature</th>
            <th className="px-3 py-2">Type</th>
            <th className="px-3 py-2">Origin</th>
            <th className="px-3 py-2">First Seen</th>
            <th className="px-3 py-2">Tags</th>
            <th className="px-3 py-2">SHA256</th>
          </tr>
        </thead>
        <tbody>
          {items.map((s) => (
            <tr
              key={s.sha256_hash}
              className="transition-colors"
              style={{ borderBottom: "1px solid rgba(0,59,0,.4)" }}
              onMouseEnter={(e) =>
                (e.currentTarget.style.background = "rgba(0,255,65,.04)")
              }
              onMouseLeave={(e) => (e.currentTarget.style.background = "")}
            >
              <td className="px-3 py-2 max-w-[180px] truncate" style={{ color: "#00ff41" }}>
                {s.signature ?? s.file_name ?? "—"}
              </td>
              <td className="px-3 py-2" style={{ color: "#f5d20a" }}>
                {s.file_type ?? "—"}
              </td>
              <td className="px-3 py-2">
                {countryFlag(s.origin_country)}{" "}
                <span style={{ color: "#009c3b" }}>{s.origin_country ?? "UNK"}</span>
              </td>
              <td className="px-3 py-2" style={{ color: "rgba(0,255,65,.45)" }}>
                {s.first_seen?.slice(0, 10) ?? "—"}
              </td>
              <td className="px-3 py-2">
                <div className="flex flex-wrap gap-1">
                  {(s.tags ?? []).slice(0, 3).map((t) => (
                    <span
                      key={t}
                      className="px-1 rounded text-[10px]"
                      style={{ border: "1px solid rgba(0,229,255,.3)", color: "#00e5ff" }}
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </td>
              <td
                className="px-3 py-2 text-[10px]"
                style={{ color: "rgba(0,255,65,.3)" }}
                title={s.sha256_hash}
              >
                {s.sha256_hash.slice(0, 16)}…
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ── APT groups tab ──────────────────────────── */
function AptPanel({ filter }: { filter: string }) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const lc = filter.toLowerCase();
  const groups = lc
    ? APT_GROUPS.filter(
        (g) =>
          g.name.toLowerCase().includes(lc) ||
          g.aliases.some((a) => a.toLowerCase().includes(lc)) ||
          g.origin.toLowerCase().includes(lc) ||
          g.targetSectors.some((s) => s.toLowerCase().includes(lc)) ||
          g.tools.some((t) => t.toLowerCase().includes(lc))
      )
    : APT_GROUPS;

  if (!groups.length)
    return (
      <p className="text-center text-green-800 py-16 font-mono text-sm">
        {">"} NO APT GROUPS MATCHED QUERY
      </p>
    );

  return (
    <div
      className="grid grid-cols-1 md:grid-cols-2 gap-4 p-4"
      style={{ animation: "fade-in-up .35s ease-out" }}
    >
      {groups.map((g) => {
        const sev = g.severity as Severity;
        const isOpen = expanded === g.name;
        return (
          <div
            key={g.name}
            className="rounded cursor-pointer transition-all"
            style={{
              background: "rgba(0,0,0,.75)",
              border: `1px solid ${SEVERITY_COLOR[sev]}40`,
              boxShadow: isOpen ? GLOW[sev] : "none",
            }}
            onClick={() => setExpanded(isOpen ? null : g.name)}
          >
            {/* card header */}
            <div className="flex items-start justify-between gap-3 p-3">
              <div className="flex items-center gap-2 min-w-0">
                <span className="text-2xl shrink-0">{g.flag}</span>
                <div className="min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span
                      className="font-bold text-sm uppercase tracking-widest"
                      style={{ color: SEVERITY_COLOR[sev] }}
                    >
                      {g.name}
                    </span>
                    <SevBadge sev={sev} />
                  </div>
                  <div
                    className="text-[10px] truncate mt-0.5"
                    style={{ color: "rgba(0,255,65,.5)" }}
                  >
                    {g.aliases.slice(0, 3).join(" · ")}
                  </div>
                </div>
              </div>
              <div className="text-right shrink-0">
                <div className="text-[10px]" style={{ color: "#f5d20a" }}>
                  {g.origin}
                </div>
                <div className="text-[10px]" style={{ color: "rgba(0,255,65,.4)" }}>
                  Since {g.activeSince}
                </div>
              </div>
            </div>

            {/* expanded body */}
            {isOpen && (
              <div
                className="border-t px-3 pb-3 pt-2 space-y-2"
                style={{ borderColor: `${SEVERITY_COLOR[sev]}25` }}
              >
                <p className="text-[11px] leading-5" style={{ color: "rgba(0,255,65,.7)" }}>
                  {g.description}
                </p>

                <div className="grid grid-cols-2 gap-x-4 text-[10px]">
                  <div>
                    <span style={{ color: "#f5d20a" }}>SPONSOR: </span>
                    <span style={{ color: "rgba(0,255,65,.6)" }}>{g.sponsor}</span>
                  </div>
                  <div>
                    <span style={{ color: "#f5d20a" }}>REGIONS: </span>
                    <span style={{ color: "rgba(0,255,65,.6)" }}>
                      {g.targetRegions.slice(0, 3).join(", ")}
                    </span>
                  </div>
                </div>

                <div>
                  <div
                    className="text-[10px] uppercase tracking-widest mb-1"
                    style={{ color: "#00e5ff" }}
                  >
                    Target Sectors
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {g.targetSectors.map((s) => (
                      <span
                        key={s}
                        className="px-1.5 py-0.5 rounded text-[10px]"
                        style={{
                          border: "1px solid rgba(0,229,255,.25)",
                          color: "rgba(0,229,255,.7)",
                        }}
                      >
                        {s}
                      </span>
                    ))}
                  </div>
                </div>

                <div>
                  <div
                    className="text-[10px] uppercase tracking-widest mb-1"
                    style={{ color: "#e60000" }}
                  >
                    Known Tools
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {g.tools.map((t) => (
                      <span
                        key={t}
                        className="px-1.5 py-0.5 rounded text-[10px]"
                        style={{
                          border: "1px solid rgba(230,0,0,.3)",
                          color: "rgba(230,0,0,.8)",
                        }}
                      >
                        {t}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

/* ── IOC results tab ─────────────────────────── */
function IocPanel({ items }: { items: IocResult[] }) {
  if (!items.length)
    return (
      <p className="text-center text-green-800 py-16 font-mono text-sm">
        {">"} NO IOCs FOUND — TRY: EMOTET · COBALT STRIKE · MIRAI · REDLINE
      </p>
    );

  const confColor = (c: number) =>
    c >= 80 ? "#e60000" : c >= 50 ? "#ff6600" : "#f5d20a";

  return (
    <div className="overflow-x-auto" style={{ animation: "fade-in-up .35s ease-out" }}>
      <table className="w-full text-xs font-mono">
        <thead>
          <tr
            className="uppercase tracking-widest text-left"
            style={{ color: "#00e5ff", borderBottom: "1px solid rgba(0,229,255,.2)" }}
          >
            <th className="px-3 py-2">IOC</th>
            <th className="px-3 py-2">Type</th>
            <th className="px-3 py-2">Malware</th>
            <th className="px-3 py-2">Confidence</th>
            <th className="px-3 py-2">First Seen</th>
            <th className="px-3 py-2">Reporter</th>
          </tr>
        </thead>
        <tbody>
          {items.map((ioc) => (
            <tr
              key={ioc.id}
              className="transition-colors"
              style={{ borderBottom: "1px solid rgba(0,229,255,.07)" }}
              onMouseEnter={(e) =>
                (e.currentTarget.style.background = "rgba(0,229,255,.04)")
              }
              onMouseLeave={(e) => (e.currentTarget.style.background = "")}
            >
              <td
                className="px-3 py-2 max-w-[220px] truncate text-[11px]"
                style={{ color: "#00e5ff" }}
                title={ioc.ioc}
              >
                {ioc.ioc}
              </td>
              <td className="px-3 py-2" style={{ color: "#f5d20a" }}>
                {ioc.ioc_type}
              </td>
              <td className="px-3 py-2" style={{ color: "#e60000" }}>
                {ioc.malware_printable}
              </td>
              <td className="px-3 py-2 font-bold" style={{ color: confColor(ioc.confidence_level) }}>
                {ioc.confidence_level}%
              </td>
              <td className="px-3 py-2" style={{ color: "rgba(0,229,255,.4)" }}>
                {ioc.first_seen?.slice(0, 10) ?? "—"}
              </td>
              <td className="px-3 py-2" style={{ color: "rgba(0,255,65,.4)" }}>
                {ioc.reporter}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ── Web Intel tab ───────────────────────────── */
function WebIntelPanel({
  wiki,
  ddg,
  query,
}: {
  wiki: WikiArticle[];
  ddg: DdgAnswer | null;
  query: string;
}) {
  if (!query) {
    return (
      <p className="text-center py-16 text-sm font-mono" style={{ color: "rgba(0,229,255,.3)" }}>
        {">"} RUN A SEARCH TO PULL LIVE INTELLIGENCE FROM THE WEB
      </p>
    );
  }

  const hasResults = ddg || wiki.length > 0;

  if (!hasResults) {
    return (
      <p className="text-center py-16 text-sm font-mono" style={{ color: "rgba(0,229,255,.3)" }}>
        {">"} NO WEB INTELLIGENCE FOUND FOR &quot;{query}&quot;
      </p>
    );
  }

  return (
    <div className="p-4 space-y-5" style={{ animation: "fade-in-up .35s ease-out" }}>

      {/* DDG instant answer */}
      {ddg && (
        <div
          className="rounded p-4"
          style={{
            background: "rgba(0,229,255,.04)",
            border: "1px solid rgba(0,229,255,.25)",
            boxShadow: "0 0 18px rgba(0,229,255,.08)",
          }}
        >
          <div className="flex items-center gap-2 mb-2">
            <span
              className="text-[10px] px-2 py-0.5 rounded uppercase tracking-widest font-bold"
              style={{ background: "rgba(0,229,255,.15)", color: "#00e5ff" }}
            >
              INSTANT ANSWER
            </span>
            <span className="text-[10px]" style={{ color: "rgba(0,229,255,.4)" }}>
              via {ddg.abstractSource}
            </span>
          </div>
          <h3
            className="text-base font-bold uppercase tracking-widest mb-2"
            style={{ color: "#00e5ff" }}
          >
            {ddg.heading}
          </h3>
          <p className="text-sm leading-6 mb-3" style={{ color: "rgba(0,229,255,.75)" }}>
            {ddg.abstract}
          </p>
          {ddg.abstractUrl && (
            <a
              href={ddg.abstractUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="text-[11px] underline underline-offset-2"
              style={{ color: "rgba(0,229,255,.5)" }}
            >
              {ddg.abstractUrl}
            </a>
          )}

          {ddg.relatedTopics.length > 0 && (
            <div className="mt-3">
              <div
                className="text-[10px] uppercase tracking-widest mb-2"
                style={{ color: "rgba(0,229,255,.4)" }}
              >
                Related Intel
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {ddg.relatedTopics.map((t) => (
                  <a
                    key={t.url}
                    href={t.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="block rounded p-2 text-[11px] leading-4 transition-all"
                    style={{
                      background: "rgba(0,0,0,.5)",
                      border: "1px solid rgba(0,229,255,.1)",
                      color: "rgba(0,229,255,.6)",
                    }}
                    onMouseEnter={(e) =>
                      (e.currentTarget.style.borderColor = "rgba(0,229,255,.4)")
                    }
                    onMouseLeave={(e) =>
                      (e.currentTarget.style.borderColor = "rgba(0,229,255,.1)")
                    }
                  >
                    {t.text.length > 120 ? t.text.slice(0, 120) + "…" : t.text}
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Wikipedia results */}
      {wiki.length > 0 && (
        <div>
          <div
            className="text-[11px] uppercase tracking-widest mb-3 flex items-center gap-2"
            style={{ color: "rgba(0,255,65,.4)" }}
          >
            <span
              className="w-2 h-2 rounded-full animate-pulse"
              style={{ background: "#00ff41" }}
            />
            WIKIPEDIA INTELLIGENCE — {wiki.length} ARTICLES
          </div>
          <div className="space-y-2">
            {wiki.map((article) => (
              <a
                key={article.url}
                href={article.url}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-start gap-3 rounded p-3 transition-all block"
                style={{
                  background: "rgba(0,0,0,.6)",
                  border: "1px solid rgba(0,255,65,.12)",
                  textDecoration: "none",
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.borderColor = "rgba(0,255,65,.4)";
                  e.currentTarget.style.boxShadow = "0 0 12px rgba(0,255,65,.08)";
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.borderColor = "rgba(0,255,65,.12)";
                  e.currentTarget.style.boxShadow = "none";
                }}
              >
                <span
                  className="mt-0.5 text-[10px] shrink-0 px-1.5 py-0.5 rounded"
                  style={{ background: "rgba(0,255,65,.1)", color: "rgba(0,255,65,.5)" }}
                >
                  WIKI
                </span>
                <div className="min-w-0">
                  <div
                    className="text-sm font-bold mb-1 uppercase tracking-wide"
                    style={{ color: "#00ff41" }}
                  >
                    {article.title}
                  </div>
                  <p className="text-[11px] leading-5" style={{ color: "rgba(0,255,65,.5)" }}>
                    {article.snippet}…
                  </p>
                  <div className="mt-1 text-[10px]" style={{ color: "rgba(0,255,65,.25)" }}>
                    {article.wordcount.toLocaleString()} words · {article.url}
                  </div>
                </div>
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/* ── Main component ─────────────────────────── */
type Tab = "malware" | "apt" | "ioc" | "web";

export default function ThreatBrowser() {
  const [query, setQuery] = useState("");
  const [activeTab, setActiveTab] = useState<Tab>("malware");
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<ThreatSearchResponse | null>(null);
  const [lastQuery, setLastQuery] = useState("");
  /**
   * A09 – Security Logging and Monitoring
   * Surfaces error state to the user instead of silently swallowing failures.
   * Distinguishes rate-limit (429), bad input (400), and network errors.
   */
  const [searchError, setSearchError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  async function runSearch() {
    const q = query.trim();
    if (!q) return;
    setLoading(true);
    setLastQuery(q);
    setSearchError(null);
    try {
      const res = await fetch(`/api/threat-search?q=${encodeURIComponent(q)}`);

      // Surface HTTP-level errors explicitly (rate-limit, bad input, etc.)
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        const msg =
          res.status === 429
            ? "RATE LIMIT EXCEEDED — wait 60 seconds before searching again."
            : res.status === 400
            ? `INVALID QUERY — ${(body as { error?: string }).error ?? "check your input."}`
            : `REQUEST FAILED — HTTP ${res.status}`;
        setSearchError(msg);
        return;
      }

      const data: ThreatSearchResponse = await res.json();
      setResults(data);
      // Auto-switch to WEB INTEL so users immediately see internet results
      setActiveTab("web");
    } catch (err) {
      // A09: log to console for observability; show user-friendly message
      console.error("[ThreatBrowser] search error:", err);
      setSearchError("NETWORK ERROR — could not reach threat intelligence APIs.");
    } finally {
      setLoading(false);
    }
  }

  function onKey(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter") runSearch();
  }

  const tabs: { id: Tab; label: string; color: string; count?: number }[] = [
    {
      id: "malware",
      label: "MALWARE SAMPLES",
      color: "#00ff41",
      count: results?.malware.length,
    },
    { id: "apt", label: "APT GROUPS", color: "#e60000" },
    {
      id: "ioc",
      label: "IOC HUNT",
      color: "#00e5ff",
      count: results?.iocs.length,
    },
    {
      id: "web",
      label: "WEB INTEL",
      color: "#f5d20a",
      count: results ? (results.wiki.length + (results.ddg ? 1 : 0)) : undefined,
    },
  ];

  const spinnerFrames = ["◐", "◓", "◑", "◒"];
  const [frame, setFrame] = useState(0);

  useEffect(() => {
    if (!loading) return;
    const id = setInterval(() => setFrame((f) => (f + 1) % 4), 180);
    return () => clearInterval(id);
  }, [loading]);

  return (
    <div
      className="relative min-h-screen overflow-x-hidden font-mono"
      style={{ background: "#050508", color: "#00ff41" }}
    >
      {/* layers */}
      <MatrixRain />
      <CornerDecor />
      <Overlays />

      {/* ── content ── */}
      <div className="relative z-10 max-w-7xl mx-auto px-4 py-8">

        {/* ── header ───────────────────────────────── */}
        <header className="mb-8 pb-4" style={{ borderBottom: "1px solid rgba(0,255,65,.15)" }}>
          <div className="flex items-center gap-4 mb-3 flex-wrap">
            <span style={{ color: "#e60000", animation: "neon-pulse-red 2s infinite", fontSize: 22 }}>★</span>
            <h1
              className="text-2xl md:text-3xl font-black uppercase tracking-[.15em]"
              style={{ color: "#00ff41", animation: "glitch 7s infinite", textShadow: "3px 0 rgba(230,0,0,.6), -3px 0 rgba(0,229,255,.6)" }}
            >
              СКАНИРОВАНИЕ УГРОЗ{" "}
              <span style={{ color: "#e60000" }}>//</span>{" "}
              <span style={{ color: "#f5d20a" }}>VARREDURA DE AMEAÇAS</span>{" "}
              <span style={{ color: "rgba(0,255,65,.5)" }}>//</span>{" "}
              THREAT SCAN
            </h1>
            <span style={{ color: "#f5d20a", animation: "neon-pulse 2.5s infinite", fontSize: 22 }}>★</span>
          </div>

          {/* status bar */}
          <div
            className="flex flex-wrap gap-4 text-[11px] uppercase tracking-widest"
            style={{ color: "rgba(0,255,65,.4)", animation: "flicker 8s infinite" }}
          >
            <span>
              <span style={{ color: "#00ff41" }}>[ SYS: ONLINE ]</span>
            </span>
            <span style={{ color: "#e60000" }}>
              [ THREAT LEVEL:{" "}
              <span style={{ letterSpacing: 2 }}>██████░░░░</span> HIGH ]
            </span>
            <span style={{ color: "#f5d20a" }}>
              [ SOURCES: MALWAREBAZAAR · THREATFOX ]
            </span>
            <span>[ APT DB: {APT_GROUPS.length} GROUPS INDEXED ]</span>
          </div>
        </header>

        {/* ── search bar ──────────────────────────── */}
        <div className="mb-6">
          <div
            className="flex items-center rounded overflow-hidden"
            style={{
              background: "rgba(0,0,0,.85)",
              border: "1px solid #00ff41",
              animation: "neon-pulse 3s infinite",
            }}
          >
            {/* prompt */}
            <span
              className="px-4 py-3 text-sm shrink-0 hidden md:block"
              style={{ color: "rgba(0,255,65,.5)", borderRight: "1px solid rgba(0,255,65,.2)" }}
            >
              THREAT_SEARCH://$
            </span>

            {/* input */}
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={onKey}
              placeholder="APT28 · EMOTET · COBALT STRIKE · LAZARUS · WANNACRY …"
              className="threat-input flex-1 bg-transparent outline-none px-4 py-3 text-sm"
              style={{ color: "#00ff41", caretColor: "#00ff41" }}
              autoComplete="off"
              spellCheck={false}
            />

            {/* cursor blink when focused */}
            <span
              className="hidden md:inline text-lg pr-2"
              style={{ color: "#00ff41", animation: "cursor-blink 1s step-end infinite" }}
            >
              ▮
            </span>

            {/* scan button */}
            <button
              onClick={runSearch}
              disabled={loading || !query.trim()}
              className="px-6 py-3 text-sm uppercase tracking-widest transition-all shrink-0 disabled:opacity-40"
              style={{
                borderLeft: "1px solid rgba(0,255,65,.3)",
                color: loading ? "#f5d20a" : "#00ff41",
                background: loading ? "rgba(245,210,10,.08)" : "rgba(0,255,65,.06)",
              }}
            >
              {loading ? spinnerFrames[frame] + " SCANNING" : "[ SCAN ]"}
            </button>
          </div>

          {/* status line */}
          <p className="mt-2 text-[11px] font-mono" style={{ color: "rgba(0,255,65,.35)" }}>
            {loading
              ? `> SCANNING GLOBAL THREAT DATABASES... ${spinnerFrames[(frame + 1) % 4]}`
              : results
              ? `> ${results.malware.length} MALWARE SIGNATURES · ${results.iocs.length} IOCs · ${results.wiki.length} WEB ARTICLES — "${lastQuery}"`
              : '> ENTER APT GROUP NAME, MALWARE FAMILY, OR INDICATOR — PRESS [ENTER] OR [SCAN]'}
          </p>

          {/* A09 – Visible error banner instead of silent failure */}
          {searchError && (
            <div
              className="mt-2 px-3 py-2 rounded text-xs font-mono"
              style={{
                background: "rgba(230,0,0,.08)",
                border: "1px solid rgba(230,0,0,.4)",
                color: "#e60000",
              }}
            >
              ⚠ {searchError}
            </div>
          )}
        </div>

        {/* ── tabs ────────────────────────────────── */}
        <div className="flex gap-1 mb-0 flex-wrap">
          {tabs.map((t) => (
            <button
              key={t.id}
              onClick={() => setActiveTab(t.id)}
              className="px-4 py-2 text-[11px] uppercase tracking-widest transition-all rounded-t"
              style={{
                color: activeTab === t.id ? "#050508" : t.color,
                background: activeTab === t.id ? t.color : "rgba(0,0,0,.6)",
                border: `1px solid ${t.color}${activeTab === t.id ? "" : "60"}`,
                borderBottom: activeTab === t.id ? `1px solid ${t.color}` : "1px solid rgba(0,0,0,0)",
                fontWeight: activeTab === t.id ? 700 : 400,
              }}
            >
              {t.label}
              {t.count !== undefined && (
                <span
                  className="ml-2 px-1.5 py-0.5 rounded-full text-[9px]"
                  style={{
                    background: activeTab === t.id ? "rgba(0,0,0,.3)" : `${t.color}25`,
                    color: activeTab === t.id ? "#050508" : t.color,
                  }}
                >
                  {t.count}
                </span>
              )}
            </button>
          ))}
        </div>

        {/* ── results panel ───────────────────────── */}
        <div
          className="rounded-b rounded-tr min-h-[400px]"
          style={{
            background: "rgba(0,0,0,.75)",
            border: `1px solid ${
              activeTab === "malware"
                ? "rgba(0,255,65,.25)"
                : activeTab === "apt"
                ? "rgba(230,0,0,.25)"
                : "rgba(0,229,255,.25)"
            }`,
          }}
        >
          {activeTab === "malware" && (
            <MalwarePanel items={results?.malware ?? []} />
          )}
          {activeTab === "apt" && <AptPanel filter={query} />}
          {activeTab === "ioc" && <IocPanel items={results?.iocs ?? []} />}
          {activeTab === "web" && (
            <WebIntelPanel
              wiki={results?.wiki ?? []}
              ddg={results?.ddg ?? null}
              query={lastQuery}
            />
          )}
        </div>

        {/* ── footer ──────────────────────────────── */}
        <footer
          className="mt-8 pt-4 text-[10px] flex flex-col md:flex-row justify-between gap-2"
          style={{ borderTop: "1px solid rgba(0,255,65,.1)", color: "rgba(0,255,65,.25)" }}
        >
          <span>SOURCES: MALWAREBAZAAR (ABUSE.CH) · THREATFOX (ABUSE.CH) · MITRE ATT&amp;CK PUBLIC DATA</span>
          <span>
            © {new Date().getFullYear()}{" "}
            <a
              href="https://www.linkedin.com/in/gino-luciano-rojo/"
              target="_blank"
              rel="noopener noreferrer"
              style={{ color: "rgba(0,229,255,.5)" }}
              className="hover:underline"
            >
              GINO LUCIANO ROJO
            </a>{" "}
            · MIT LICENSE · [UNCLASSIFIED // EDUCATIONAL USE ONLY]
          </span>
        </footer>
      </div>
    </div>
  );
}
