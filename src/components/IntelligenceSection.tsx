import React, {useMemo, useState} from 'react';
import {
  AlertOctagon,
  Bookmark,
  BookOpen,
  ExternalLink,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {ASSETS} from '../data/platformData';
import {
  HACKER_KNOWLEDGE_BASE,
  RESEARCH_FRAMEWORKS,
  THREAT_ADVISORIES,
  type ThreatAdvisory,
} from '../data/intelligenceData';
import {ThreatIntelAdvancedPanel} from './ThreatIntelAdvancedPanel';

interface IntelligenceSectionProps {
  view: 'research' | 'threats' | 'knowledge';
  bookmarkedIds: Set<string>;
  onToggleBookmark: (itemType: string, itemId: string, title: string) => Promise<void>;
  onAskJarvis: (prompt: string, mode?: string) => void;
}

export const IntelligenceSection: React.FC<IntelligenceSectionProps> = ({
  view,
  bookmarkedIds,
  onToggleBookmark,
  onAskJarvis,
}) => {
  // Threat Intelligence filters
  const [severityFilter, setSeverityFilter] = useState<string>('All');
  const [categoryFilter, setCategoryFilter] = useState<string>('All');
  const [vendorFilter, setVendorFilter] = useState<string>('All');
  const [kevOnly, setKevOnly] = useState(false);
  const [threatSearch, setThreatSearch] = useState('');
  const [selectedAdvisory, setSelectedAdvisory] = useState<ThreatAdvisory>(THREAT_ADVISORIES[0]);

  const threatCategories = useMemo(
    () => ['All', ...Array.from(new Set(THREAT_ADVISORIES.map((t) => t.category)))],
    [],
  );
  const threatVendors = useMemo(
    () => ['All', ...Array.from(new Set(THREAT_ADVISORIES.map((t) => t.vendor)))],
    [],
  );

  // Research domain filter
  const [researchDomain, setResearchDomain] = useState<string>('All');

  // Knowledge base filter
  const [kbCategory, setKbCategory] = useState<string>('All');
  const [selectedKbId, setSelectedKbId] = useState<string>(HACKER_KNOWLEDGE_BASE[0].id);

  const filteredThreats = useMemo(() => {
    const q = threatSearch.trim().toLowerCase();
    return THREAT_ADVISORIES.filter((t) => {
      const sevOk = severityFilter === 'All' || t.severity === severityFilter;
      const catOk = categoryFilter === 'All' || t.category === categoryFilter;
      const vendorOk = vendorFilter === 'All' || t.vendor === vendorFilter;
      const kevOk = !kevOnly || t.cisaKev;
      const qOk =
        !q ||
        t.cveId.toLowerCase().includes(q) ||
        t.title.toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q) ||
        t.vendor.toLowerCase().includes(q) ||
        t.summary.toLowerCase().includes(q);
      return sevOk && catOk && vendorOk && kevOk && qOk;
    });
  }, [severityFilter, categoryFilter, vendorFilter, kevOnly, threatSearch]);

  const filteredResearch = useMemo(() => {
    if (researchDomain === 'All') return RESEARCH_FRAMEWORKS;
    return RESEARCH_FRAMEWORKS.filter((r) => r.domain === researchDomain);
  }, [researchDomain]);

  const filteredKb = useMemo(() => {
    if (kbCategory === 'All') return HACKER_KNOWLEDGE_BASE;
    return HACKER_KNOWLEDGE_BASE.filter((k) => k.category === kbCategory);
  }, [kbCategory]);

  const activeKb =
    HACKER_KNOWLEDGE_BASE.find((k) => k.id === selectedKbId) ?? HACKER_KNOWLEDGE_BASE[0];

  const severityColor = (sev: ThreatAdvisory['severity']) => {
    switch (sev) {
      case 'Critical':
        return 'text-rose-600 dark:text-rose-400';
      case 'High':
        return 'text-amber-600 dark:text-amber-400';
      case 'Medium':
        return 'text-cyan-600 dark:text-cyan-400';
      default:
        return 'text-emerald-600 dark:text-emerald-400';
    }
  };

  if (view === 'research') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="grid items-stretch gap-8 lg:grid-cols-12">
          <div className="flex flex-col justify-center lg:col-span-7">
            <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
              ALX Research Center
            </p>
            <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
              Security Frameworks, Architecture & White Papers
            </h1>
            <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-300">
              Authoritative engineering guidance spanning OWASP Top 10, MITRE ATT&CK, NIST CSF 2.0,
              CWE/CAPEC taxonomy, Zero-Trust cloud blueprints, secure coding standards, and Purple
              Team operations.
            </p>
            <div className="mt-6 flex flex-wrap gap-1.5">
              {['All', 'Frameworks', 'Architecture', 'Operations', 'White Papers'].map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setResearchDomain(d)}
                  className={`rounded-lg px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                    researchDomain === d
                      ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                      : 'bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-[#0B1120] dark:text-slate-400 dark:hover:text-white'
                  }`}
                >
                  {d}
                </button>
              ))}
            </div>
          </div>

          <div className="relative overflow-hidden rounded-2xl border border-slate-200 bg-slate-950 lg:col-span-5 dark:border-slate-800">
            <img
              src={ASSETS.zeroTrust}
              alt="Isometric zero-trust cryptographic security module"
              referrerPolicy="no-referrer"
              className="h-full min-h-[240px] w-full object-cover"
            />
            <div className="absolute inset-0 bg-gradient-to-t from-[#05070D]/85 via-transparent to-transparent" />
            <div className="absolute right-5 bottom-5 left-5">
              <p className="text-xs font-medium text-cyan-300">Featured Architectural Study</p>
              <p className="mt-1 font-display text-lg font-semibold text-white">
                Zero-Trust Cryptographic Boundaries · NIST SP 800-207
              </p>
            </div>
          </div>
        </div>

        <div className="mt-10 grid gap-6 md:grid-cols-2">
          {filteredResearch.map((item) => {
            const saved = bookmarkedIds.has(`research:${item.id}`);
            return (
              <article
                key={item.id}
                className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]"
              >
                <div>
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span>
                      {item.domain} · <span className="font-mono">{item.code}</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => onToggleBookmark('research', item.id, item.title)}
                      aria-label={`Bookmark ${item.title}`}
                      className={saved ? 'text-cyan-500' : 'text-slate-400 hover:text-slate-700 dark:hover:text-white'}
                    >
                      <Bookmark className="h-4 w-4" fill={saved ? 'currentColor' : 'none'} />
                    </button>
                  </div>

                  <h2 className="mt-2 font-display text-xl font-semibold text-slate-900 dark:text-white">
                    {item.title}
                  </h2>
                  <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                    {item.summary}
                  </p>

                  <ul className="mt-4 space-y-1.5 border-t border-slate-100 pt-4 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-300">
                    {item.keyPillars.map((pillar, i) => (
                      <li key={i}>— {pillar}</li>
                    ))}
                  </ul>
                </div>

                <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-4 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() =>
                      onAskJarvis(`Explain ${item.title} (${item.code}) and provide a practical enterprise implementation checklist.`)
                    }
                    className="text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                  >
                    Ask Jarvis to Deep-Dive
                  </button>
                  <a
                    href={item.referenceUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
                  >
                    Official Standard
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                </div>
              </article>
            );
          })}
        </div>
      </section>
    );
  }

  if (view === 'threats') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="grid items-stretch gap-8 lg:grid-cols-12">
          <div className="flex flex-col justify-center lg:col-span-7">
            <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
              Global Threat Intelligence Portal
            </p>
            <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
              CVEs, CISA KEV & Defensive Advisories
            </h1>
            <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-300">
              Actionable vulnerability triage combining CVSS severity, EPSS probability, CISA Known
              Exploited Vulnerabilities status, Patch Tuesday bulletins, and MITRE ATT&CK detection
              guidance.
            </p>
          </div>
          <div className="relative overflow-hidden rounded-2xl border border-slate-200 bg-slate-950 lg:col-span-5 dark:border-slate-800">
            <img
              src={ASSETS.threatIntel}
              alt="Faceted obsidian crystal prism refracting cyan and violet intelligence beams"
              referrerPolicy="no-referrer"
              className="h-full min-h-[210px] w-full object-cover"
            />
            <div className="absolute inset-0 bg-gradient-to-t from-[#05070D]/85 via-transparent to-transparent" />
            <div className="absolute right-5 bottom-5 left-5">
              <p className="font-mono text-xs text-cyan-300 tabular-nums">
                {THREAT_ADVISORIES.filter((a) => a.cisaKev).length} Active CISA KEV Bulletins ·{' '}
                {THREAT_ADVISORIES.filter((a) => a.severity === 'Critical').length} Critical
              </p>
            </div>
          </div>
        </div>

        {/* Search & Severity Filters */}
        <div className="mt-8 flex flex-col gap-4 border-y border-slate-200 py-5 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800">
          <div className="relative max-w-md flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={threatSearch}
              onChange={(e) => setThreatSearch(e.target.value)}
              placeholder="Search CVE ID, vendor, APT, ransomware, or Patch Tuesday..."
              className="w-full rounded-xl border border-slate-200 bg-white py-2.5 pr-4 pl-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-100"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              aria-label="Filter by Threat Category"
              className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-200"
            >
              {threatCategories.map((c) => (
                <option key={c} value={c}>
                  {c === 'All' ? 'All Categories' : c}
                </option>
              ))}
            </select>
            <select
              value={vendorFilter}
              onChange={(e) => setVendorFilter(e.target.value)}
              aria-label="Filter by Vendor"
              className="rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-200"
            >
              {threatVendors.map((v) => (
                <option key={v} value={v}>
                  {v === 'All' ? 'All Vendors' : v}
                </option>
              ))}
            </select>
            <div className="flex items-center gap-1 rounded-xl bg-slate-100 p-1 dark:bg-[#0B1120]">
              {['All', 'Critical', 'High', 'Medium'].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    severityFilter === sev
                      ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setKevOnly((k) => !k)}
              className={`rounded-xl border px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                kevOnly
                  ? 'border-rose-500/50 bg-rose-500/10 text-rose-600 dark:text-rose-300'
                  : 'border-slate-200 text-slate-600 hover:text-slate-900 dark:border-slate-800 dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              CISA KEV Only
            </button>
          </div>
        </div>

        {/* Feed + Detail Split */}
        <div className="mt-8 grid gap-8 lg:grid-cols-12">
          <div className="space-y-3 lg:col-span-7">
            {filteredThreats.map((adv) => {
              const selected = adv.id === selectedAdvisory.id;
              return (
                <button
                  key={adv.id}
                  type="button"
                  onClick={() => setSelectedAdvisory(adv)}
                  className={`w-full rounded-2xl border p-5 text-left transition-colors ${
                    selected
                      ? 'border-cyan-500 bg-cyan-500/5'
                      : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-[#0B1120] dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {adv.cveId}
                    </span>
                    <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      <span className={`font-semibold ${severityColor(adv.severity)}`}>
                        {adv.severity}
                      </span>{' '}
                      · CVSS {adv.cvss.toFixed(1)} · {adv.published}
                    </span>
                  </div>
                  <h3 className="mt-2 font-display text-base font-semibold text-slate-900 dark:text-white">
                    {adv.title}
                  </h3>
                  <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                    {adv.category} · {adv.vendor}
                    {adv.cisaKev ? ' · Listed in CISA KEV Catalog' : ''}
                  </p>
                </button>
              );
            })}
            {filteredThreats.length === 0 && (
              <div className="rounded-2xl border border-slate-200 p-10 text-center text-sm text-slate-500 dark:border-slate-800 dark:text-slate-400">
                No advisories match your current filter.
              </div>
            )}
          </div>

          <div className="lg:col-span-5">
            <div className="sticky top-24 rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p className="font-mono text-xs font-semibold text-cyan-600 dark:text-cyan-400">
                    {selectedAdvisory.cveId} · {selectedAdvisory.mitreRef}
                  </p>
                  <h2 className="mt-1.5 font-display text-xl font-semibold text-slate-900 dark:text-white">
                    {selectedAdvisory.title}
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    onToggleBookmark('cve', selectedAdvisory.id, `${selectedAdvisory.cveId}: ${selectedAdvisory.title}`)
                  }
                  aria-label="Bookmark advisory"
                  className={
                    bookmarkedIds.has(`cve:${selectedAdvisory.id}`)
                      ? 'text-cyan-500'
                      : 'text-slate-400 hover:text-slate-700 dark:hover:text-white'
                  }
                >
                  <Bookmark
                    className="h-4 w-4"
                    fill={bookmarkedIds.has(`cve:${selectedAdvisory.id}`) ? 'currentColor' : 'none'}
                  />
                </button>
              </div>

              <div className="mt-4 grid grid-cols-3 gap-3 border-y border-slate-100 py-4 text-xs dark:border-slate-800">
                <div>
                  <span className="text-slate-500 dark:text-slate-400">Severity</span>
                  <p className={`mt-0.5 font-semibold ${severityColor(selectedAdvisory.severity)}`}>
                    {selectedAdvisory.severity}
                  </p>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400">CVSS v3.1</span>
                  <p className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums dark:text-white">
                    {selectedAdvisory.cvss.toFixed(1)}
                  </p>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400">EPSS 30d</span>
                  <p className="mt-0.5 font-mono font-semibold text-slate-900 tabular-nums dark:text-white">
                    {selectedAdvisory.epss}
                  </p>
                </div>
              </div>

              <div className="mt-5 space-y-4 text-sm">
                <div>
                  <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                    <AlertOctagon className="h-3.5 w-3.5 text-rose-500" />
                    Technical Summary
                  </h3>
                  <p className="mt-1.5 leading-relaxed text-slate-600 dark:text-slate-300">
                    {selectedAdvisory.summary}
                  </p>
                </div>
                <div>
                  <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                    <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
                    Defensive Mitigation
                  </h3>
                  <p className="mt-1.5 leading-relaxed text-slate-600 dark:text-slate-300">
                    {selectedAdvisory.defensiveMitigation}
                  </p>
                </div>
                <div>
                  <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                    <ShieldAlert className="h-3.5 w-3.5 text-cyan-500" />
                    SOC Detection Guidance
                  </h3>
                  <p className="mt-1.5 leading-relaxed text-slate-600 dark:text-slate-300">
                    {selectedAdvisory.detectionGuidance}
                  </p>
                </div>
              </div>

              <button
                type="button"
                onClick={() =>
                  onAskJarvis(
                    `Provide a defensive incident-response playbook and Sigma detection strategy for ${selectedAdvisory.cveId} (${selectedAdvisory.title}).`,
                    'cve-analyzer',
                  )
                }
                className="mt-6 w-full rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
              >
                Analyze CVE & Playbook with Jarvis
              </button>
            </div>
          </div>
        </div>

        <ThreatIntelAdvancedPanel onAskJarvis={onAskJarvis} />
      </section>
    );
  }

  // Knowledge Base View
  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      <div className="max-w-3xl">
        <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
          Hacker Knowledge Base · Educational & Defensive Archive
        </p>
        <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
          Historical Milestones, Ethical Pioneers & APT Profiles
        </h1>
        <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-300">
          Strictly educational dossiers analyzing how key historical events, bug bounty pioneers,
          and documented threat actor clusters shaped modern enterprise detection and defense.
        </p>
      </div>

      <div className="mt-8 flex flex-wrap gap-1.5 border-y border-slate-200 py-4 dark:border-slate-800">
        {[
          'All',
          'Historical Figures',
          'Ethical Researchers',
          'APT & Nation-State',
          'Hacktivist Movements',
        ].map((cat) => (
          <button
            key={cat}
            type="button"
            onClick={() => setKbCategory(cat)}
            className={`rounded-lg px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
              kbCategory === cat
                ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-white'
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      <div className="mt-8 grid gap-8 lg:grid-cols-12">
        <div className="space-y-2.5 lg:col-span-4">
          {filteredKb.map((entry) => (
            <button
              key={entry.id}
              type="button"
              onClick={() => setSelectedKbId(entry.id)}
              className={`w-full rounded-xl border p-4 text-left transition-colors ${
                entry.id === activeKb.id
                  ? 'border-cyan-500 bg-cyan-500/10'
                  : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-[#0B1120] dark:hover:border-slate-700'
              }`}
            >
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {entry.category} · {entry.era}
              </p>
              <p className="mt-1 font-display text-sm font-semibold text-slate-900 dark:text-white">
                {entry.name}
              </p>
            </button>
          ))}
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-6 sm:p-8 lg:col-span-8 dark:border-slate-800 dark:bg-[#0B1120]">
          <p className="text-xs font-medium text-cyan-600 dark:text-cyan-400">
            {activeKb.category} · {activeKb.era}
          </p>
          <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
            {activeKb.name}
          </h2>
          <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            {activeKb.summary}
          </p>

          {/* Timeline */}
          <div className="mt-6 border-t border-slate-200 pt-6 dark:border-slate-800">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
              <BookOpen className="h-4 w-4 text-cyan-500" />
              Historical Timeline
            </h3>
            <ol className="mt-3 space-y-2.5 text-sm">
              {activeKb.timeline.map((t, idx) => (
                <li key={idx} className="flex gap-4">
                  <span className="w-20 shrink-0 font-mono text-xs font-semibold text-cyan-600 tabular-nums dark:text-cyan-400">
                    {t.year}
                  </span>
                  <span className="text-slate-600 dark:text-slate-300">{t.event}</span>
                </li>
              ))}
            </ol>
          </div>

          <div className="mt-6 grid gap-6 border-t border-slate-200 pt-6 md:grid-cols-2 dark:border-slate-800">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Documented Techniques & MITRE ATT&CK
              </h3>
              <ul className="mt-2 space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                {activeKb.knownTechniques.map((k, i) => (
                  <li key={i}>— {k}</li>
                ))}
              </ul>
              <p className="mt-3 font-mono text-xs text-violet-600 dark:text-violet-400">
                {activeKb.mitreMapping.join(' · ')}
              </p>
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Detection & Enterprise Defense
              </h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                <strong className="text-slate-800 dark:text-slate-100">Detection:</strong>{' '}
                {activeKb.detection}
              </p>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                <strong className="text-slate-800 dark:text-slate-100">Defense:</strong>{' '}
                {activeKb.defense}
              </p>
              <p className="mt-2 font-mono text-xs text-slate-500 dark:text-slate-400">
                Related References: {activeKb.relatedCves.join(', ')}
              </p>
            </div>
          </div>

          <div className="mt-6 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4 text-sm text-slate-800 dark:text-emerald-200">
            <strong className="font-semibold">Defensive Security Lesson:</strong>{' '}
            {activeKb.securityLesson}
          </div>
        </div>
      </div>
    </section>
  );
};
