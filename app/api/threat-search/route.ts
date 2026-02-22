import { NextRequest, NextResponse } from "next/server";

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

function stripHtml(html: string): string {
  return html.replace(/<[^>]+>/g, "");
}

export async function GET(request: NextRequest) {
  const q = new URL(request.url).searchParams.get("q")?.trim() ?? "";

  if (q.length < 2) {
    return NextResponse.json({ malware: [], iocs: [], wiki: [], ddg: null });
  }

  const cyberQ = `${q} malware cyber threat`;

  const [mbRes, tfRes, wikiRes, ddgRes] = await Promise.allSettled([
    // MalwareBazaar
    fetch("https://mb-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `query=get_siginfo&signature=${encodeURIComponent(q)}&limit=25`,
      cache: "no-store",
    }),
    // ThreatFox
    fetch("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: "search_ioc", search_term: q }),
      cache: "no-store",
    }),
    // Wikipedia search
    fetch(
      `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(cyberQ)}&srlimit=8&format=json&origin=*`,
      { cache: "no-store" }
    ),
    // DuckDuckGo Instant Answer
    fetch(
      `https://api.duckduckgo.com/?q=${encodeURIComponent(cyberQ)}&format=json&no_redirect=1&no_html=1&skip_disambig=1`,
      { cache: "no-store" }
    ),
  ]);

  let malware: MalwareSample[] = [];
  let iocs: IocResult[] = [];
  let wiki: WikiArticle[] = [];
  let ddg: DdgAnswer | null = null;

  if (mbRes.status === "fulfilled" && mbRes.value.ok) {
    const json = await mbRes.value.json();
    malware = Array.isArray(json.data) ? json.data : [];
  }

  if (tfRes.status === "fulfilled" && tfRes.value.ok) {
    const json = await tfRes.value.json();
    iocs = Array.isArray(json.data) ? json.data.slice(0, 25) : [];
  }

  if (wikiRes.status === "fulfilled" && wikiRes.value.ok) {
    const json = await wikiRes.value.json();
    const hits = json?.query?.search ?? [];
    wiki = hits.map(
      (h: { title: string; snippet: string; wordcount: number }) => ({
        title: h.title,
        snippet: stripHtml(h.snippet),
        url: `https://en.wikipedia.org/wiki/${encodeURIComponent(h.title.replace(/ /g, "_"))}`,
        wordcount: h.wordcount,
      })
    );
  }

  if (ddgRes.status === "fulfilled" && ddgRes.value.ok) {
    const json = await ddgRes.value.json();
    if (json.Abstract) {
      ddg = {
        heading: json.Heading ?? q,
        abstract: json.Abstract,
        abstractUrl: json.AbstractURL ?? "",
        abstractSource: json.AbstractSource ?? "",
        relatedTopics: (json.RelatedTopics ?? [])
          .filter((t: { Text?: string; FirstURL?: string }) => t.Text && t.FirstURL)
          .slice(0, 6)
          .map((t: { Text: string; FirstURL: string }) => ({
            text: t.Text,
            url: t.FirstURL,
          })),
      };
    }
  }

  return NextResponse.json({
    malware,
    iocs,
    wiki,
    ddg,
  } satisfies ThreatSearchResponse);
}
