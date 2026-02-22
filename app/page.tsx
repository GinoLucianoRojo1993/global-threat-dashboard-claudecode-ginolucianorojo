import MatrixRain from "@/app/components/MatrixRain";
import {
  getRecentMalware,
  aggregateByTag,
  aggregateByCountry,
  aggregateByType,
} from "@/app/lib/malwareBazaar";
import { KNOWN_RANSOMWARE_GROUPS } from "@/app/lib/ransomwareGroups";

function StatCard({
  label,
  value,
  sub,
}: {
  label: string;
  value: string | number;
  sub?: string;
}) {
  return (
    <div className="border border-green-500/40 bg-black/60 p-4 rounded backdrop-blur-sm">
      <p className="text-green-500/60 text-xs uppercase tracking-widest mb-1 font-mono">
        {label}
      </p>
      <p className="text-green-400 text-3xl font-mono font-bold">{value}</p>
      {sub && <p className="text-green-600 text-xs font-mono mt-1">{sub}</p>}
    </div>
  );
}

function Bar({ pct, color = "bg-green-500" }: { pct: number; color?: string }) {
  return (
    <div className="h-2 w-full bg-green-950 rounded overflow-hidden">
      <div
        className={`h-full ${color} rounded transition-all`}
        style={{ width: `${Math.min(pct, 100)}%` }}
      />
    </div>
  );
}

export default async function Home() {
  const samples = await getRecentMalware();
  const topTags = aggregateByTag(samples);
  const topCountries = aggregateByCountry(samples);
  const topTypes = aggregateByType(samples);
  const maxTagCount = topTags[0]?.count ?? 1;
  const maxCountryCount = topCountries[0]?.count ?? 1;
  const maxTypeCount = topTypes[0]?.count ?? 1;
  const recentSamples = samples.slice(0, 15);

  const countryFlag = (code: string | null) => {
    if (!code || code === "Unknown") return "🌐";
    return code
      .toUpperCase()
      .replace(/./g, (c) =>
        String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65)
      );
  };

  return (
    <div className="relative min-h-screen bg-black font-mono text-green-400 overflow-x-hidden">
      <MatrixRain />

      <div className="relative z-10 max-w-7xl mx-auto px-4 py-8">

        {/* Nav */}
        <nav className="flex gap-3 mb-4 text-xs font-mono">
          <span className="text-green-600 uppercase tracking-widest">[ MODULES ]</span>
          <a
            href="/"
            className="text-green-400 border-b border-green-500 uppercase tracking-widest"
          >
            DASHBOARD
          </a>
          <span className="text-green-800">/</span>
          <a
            href="/threat-search"
            className="text-green-600 hover:text-green-400 uppercase tracking-widest transition-colors"
          >
            THREAT BROWSER
          </a>
        </nav>

        {/* Header */}
        <header className="mb-8 border-b border-green-500/30 pb-6">
          <div className="flex items-center gap-3 mb-2">
            <span className="text-green-500 text-xl animate-pulse">▮</span>
            <h1 className="text-2xl md:text-3xl font-bold text-green-300 tracking-widest uppercase">
              Global Threat Intelligence Dashboard
            </h1>
          </div>
          <p className="text-green-600 text-sm tracking-wide">
            LIVE FEED — MalwareBazaar (abuse.ch) · {samples.length} samples
            indexed · Data refreshes every 5 min
          </p>
          <p className="text-green-700 text-xs mt-1 tracking-widest">
            [SYSTEM ONLINE] MONITORING GLOBAL MALWARE &amp; RANSOMWARE ACTIVITY
          </p>
        </header>

        {/* Stat cards */}
        <section className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-8">
          <StatCard
            label="Samples Indexed"
            value={samples.length}
            sub="last 100 reported"
          />
          <StatCard
            label="Countries Affected"
            value={topCountries.filter((c) => c.country !== "Unknown").length}
            sub="origin countries"
          />
          <StatCard
            label="Unique Families"
            value={topTags.length}
            sub="malware families"
          />
          <StatCard
            label="Threat Groups"
            value={KNOWN_RANSOMWARE_GROUPS.length}
            sub="active ransomware gangs"
          />
        </section>

        {/* Main grid */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-8">

          {/* Recent malware feed */}
          <div className="lg:col-span-2 border border-green-500/30 bg-black/60 rounded backdrop-blur-sm">
            <div className="border-b border-green-500/30 px-4 py-3 flex items-center gap-2">
              <span className="w-2 h-2 rounded-full bg-green-400 animate-pulse" />
              <h2 className="text-green-300 text-sm uppercase tracking-widest">
                Live Malware Feed
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-green-900 text-green-600 uppercase tracking-widest">
                    <th className="text-left px-4 py-2">Name / Signature</th>
                    <th className="text-left px-4 py-2">Type</th>
                    <th className="text-left px-4 py-2">Origin</th>
                    <th className="text-left px-4 py-2">First Seen</th>
                    <th className="text-left px-4 py-2">Tags</th>
                  </tr>
                </thead>
                <tbody>
                  {recentSamples.map((s) => (
                    <tr
                      key={s.sha256_hash}
                      className="border-b border-green-900/40 hover:bg-green-900/10 transition-colors"
                    >
                      <td className="px-4 py-2 text-green-300 max-w-[180px] truncate">
                        {s.signature ?? s.file_name ?? "—"}
                      </td>
                      <td className="px-4 py-2 text-green-500">
                        {s.file_type ?? "—"}
                      </td>
                      <td className="px-4 py-2">
                        {countryFlag(s.origin_country)}{" "}
                        <span className="text-green-600">
                          {s.origin_country ?? "UNK"}
                        </span>
                      </td>
                      <td className="px-4 py-2 text-green-700 whitespace-nowrap">
                        {s.first_seen?.slice(0, 10) ?? "—"}
                      </td>
                      <td className="px-4 py-2">
                        <div className="flex flex-wrap gap-1">
                          {(s.tags ?? []).slice(0, 2).map((tag) => (
                            <span
                              key={tag}
                              className="border border-green-700/50 text-green-600 px-1 rounded text-[10px]"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                  {recentSamples.length === 0 && (
                    <tr>
                      <td
                        colSpan={5}
                        className="px-4 py-8 text-center text-green-700"
                      >
                        [NO DATA — API UNREACHABLE]
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Right column: countries + types */}
          <div className="flex flex-col gap-6">
            {/* Countries */}
            <div className="border border-green-500/30 bg-black/60 rounded backdrop-blur-sm">
              <div className="border-b border-green-500/30 px-4 py-3 flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
                <h2 className="text-green-300 text-sm uppercase tracking-widest">
                  Origin Countries
                </h2>
              </div>
              <div className="px-4 py-3 space-y-3">
                {topCountries.map(({ country, count }) => (
                  <div key={country}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-green-400">
                        {countryFlag(country)} {country}
                      </span>
                      <span className="text-green-600">{count}</span>
                    </div>
                    <Bar pct={(count / maxCountryCount) * 100} color="bg-green-500" />
                  </div>
                ))}
                {topCountries.length === 0 && (
                  <p className="text-green-800 text-xs">[NO DATA]</p>
                )}
              </div>
            </div>

            {/* File types */}
            <div className="border border-green-500/30 bg-black/60 rounded backdrop-blur-sm">
              <div className="border-b border-green-500/30 px-4 py-3 flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-yellow-500 animate-pulse" />
                <h2 className="text-green-300 text-sm uppercase tracking-widest">
                  Malware Types
                </h2>
              </div>
              <div className="px-4 py-3 space-y-3">
                {topTypes.map(({ type, count }) => (
                  <div key={type}>
                    <div className="flex justify-between text-xs mb-1">
                      <span className="text-green-400 uppercase">{type}</span>
                      <span className="text-green-600">{count}</span>
                    </div>
                    <Bar pct={(count / maxTypeCount) * 100} color="bg-yellow-600" />
                  </div>
                ))}
                {topTypes.length === 0 && (
                  <p className="text-green-800 text-xs">[NO DATA]</p>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Top malware tags */}
        <section className="border border-green-500/30 bg-black/60 rounded backdrop-blur-sm mb-8">
          <div className="border-b border-green-500/30 px-4 py-3 flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-orange-500 animate-pulse" />
            <h2 className="text-green-300 text-sm uppercase tracking-widest">
              Top Malware Families / Tags
            </h2>
          </div>
          <div className="px-4 py-4 grid grid-cols-2 md:grid-cols-4 gap-4">
            {topTags.map(({ tag, count }) => (
              <div key={tag}>
                <div className="flex justify-between text-xs mb-1">
                  <span className="text-orange-400 font-bold">{tag}</span>
                  <span className="text-green-600">{count}</span>
                </div>
                <Bar pct={(count / maxTagCount) * 100} color="bg-orange-500" />
              </div>
            ))}
            {topTags.length === 0 && (
              <p className="text-green-800 text-xs col-span-4">[NO DATA]</p>
            )}
          </div>
        </section>

        {/* Ransomware groups */}
        <section className="border border-red-500/30 bg-black/60 rounded backdrop-blur-sm mb-8">
          <div className="border-b border-red-500/30 px-4 py-3 flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse" />
            <h2 className="text-red-400 text-sm uppercase tracking-widest">
              Known Ransomware Groups
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-red-900/50 text-red-700 uppercase tracking-widest">
                  <th className="text-left px-4 py-2">Group</th>
                  <th className="text-left px-4 py-2">Origin</th>
                  <th className="text-left px-4 py-2">Victims</th>
                  <th className="text-left px-4 py-2">Avg Ransom</th>
                  <th className="text-left px-4 py-2">Target Sectors</th>
                  <th className="text-left px-4 py-2">Encryption</th>
                </tr>
              </thead>
              <tbody>
                {KNOWN_RANSOMWARE_GROUPS.map((group) => (
                  <tr
                    key={group.name}
                    className="border-b border-red-900/20 hover:bg-red-900/10 transition-colors"
                  >
                    <td className="px-4 py-3">
                      <div className="text-red-300 font-bold">{group.name}</div>
                      <div className="text-green-700 mt-0.5 max-w-[200px] truncate">
                        {group.description}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-green-400">
                      {countryFlag(group.originCountry)} {group.originCountry}
                    </td>
                    <td className="px-4 py-3 text-red-400 font-bold">
                      {group.totalVictims.toLocaleString()}+
                    </td>
                    <td className="px-4 py-3 text-yellow-400">
                      ${(group.avgRansomUsd / 1000).toFixed(0)}K
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {group.targetSectors.slice(0, 2).map((s) => (
                          <span
                            key={s}
                            className="border border-red-800/50 text-red-600 px-1 rounded text-[10px]"
                          >
                            {s}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-green-600">
                      {group.encryptionMethod}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Footer */}
        <footer className="border-t border-green-900 pt-4 text-green-800 text-xs flex flex-col md:flex-row justify-between gap-2">
          <span>
            DATA SOURCES: MalwareBazaar (abuse.ch) · Curated threat intelligence
          </span>
          <span>[CLASSIFICATION: UNCLASSIFIED // FOR EDUCATIONAL USE ONLY]</span>
          <span className="text-green-700">
            © {new Date().getFullYear()} Gino Luciano Rojo · Licensed under MIT ·{" "}
            <a
              href="https://www.linkedin.com/in/gino-luciano-rojo/"
              target="_blank"
              rel="noopener noreferrer"
              className="text-green-500 hover:text-green-300 underline underline-offset-2 transition-colors"
            >
              LinkedIn
            </a>
          </span>
        </footer>
      </div>
    </div>
  );
}
