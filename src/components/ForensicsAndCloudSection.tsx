import React, {useMemo, useState} from 'react';
import {
  Check,
  CheckSquare,
  Cloud,
  Copy,
  FileSearch,
  HardDrive,
  Plus,
  ShieldCheck,
  Sparkles,
  Square,
  Terminal,
} from 'lucide-react';
import {
  CLOUD_SECURITY_MODULES,
  FORENSICS_DOMAINS,
  FORENSIC_TIMELINE_SAMPLE,
} from '../data/centersData';

interface ForensicsAndCloudSectionProps {
  view: 'forensics' | 'cloud';
  onAskJarvis: (prompt: string, mode?: string) => void;
}

export const ForensicsAndCloudSection: React.FC<ForensicsAndCloudSectionProps> = ({
  view,
  onAskJarvis,
}) => {
  // Digital Forensics state
  const [selectedForensicId, setSelectedForensicId] = useState(FORENSICS_DOMAINS[0].id);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [evidenceLog, setEvidenceLog] = useState([
    {
      id: 'EV-001',
      item: 'prod-api-04_ram.raw',
      collector: 'S. Patel (DFIR Lead)',
      sha256: '8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4',
      acquiredAt: '2026-12-14T08:21:00Z',
    },
    {
      id: 'EV-002',
      item: 'edge_gateway_pcap_0800.pcapng',
      collector: 'M. Lindqvist (SOC Tier 3)',
      sha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
      acquiredAt: '2026-12-14T08:24:15Z',
    },
  ]);
  const [newEvidenceItem, setNewEvidenceItem] = useState('');
  const [newCollector, setNewCollector] = useState('');

  // Cloud Security state
  const [cloudDomainFilter, setCloudDomainFilter] = useState<string>('All');
  const [selectedCloudId, setSelectedCloudId] = useState(CLOUD_SECURITY_MODULES[0].id);
  const [verifiedControls, setVerifiedControls] = useState<Set<string>>(
    () => new Set(['aws:0', 'aws:1', 'docker:0', 'kubernetes:0', 'zero-trust:0']),
  );

  const activeForensic =
    FORENSICS_DOMAINS.find((f) => f.id === selectedForensicId) ?? FORENSICS_DOMAINS[0];

  const filteredCloudModules = useMemo(
    () =>
      CLOUD_SECURITY_MODULES.filter(
        (m) => cloudDomainFilter === 'All' || m.domain === cloudDomainFilter,
      ),
    [cloudDomainFilter],
  );
  const activeCloud =
    CLOUD_SECURITY_MODULES.find((c) => c.id === selectedCloudId) ?? CLOUD_SECURITY_MODULES[0];

  const totalCloudControls = CLOUD_SECURITY_MODULES.reduce((acc, m) => acc + m.controls.length, 0);
  const cloudPosturePct = Math.round((verifiedControls.size / totalCloudControls) * 100);

  const copySnippet = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    window.setTimeout(() => setCopiedKey(null), 1500);
  };

  const addEvidenceRecord = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newEvidenceItem.trim()) return;
    const enc = new TextEncoder().encode(`${newEvidenceItem.trim()}|${Date.now()}`);
    const digest = await crypto.subtle.digest('SHA-256', enc);
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    setEvidenceLog((prev) => [
      {
        id: `EV-${String(prev.length + 1).padStart(3, '0')}`,
        item: newEvidenceItem.trim(),
        collector: newCollector.trim() || 'Assigned DFIR Analyst',
        sha256: hex,
        acquiredAt: new Date().toISOString(),
      },
      ...prev,
    ]);
    setNewEvidenceItem('');
    setNewCollector('');
  };

  const toggleCloudControl = (key: string) => {
    setVerifiedControls((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  if (view === 'forensics') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
          <div>
            <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
              Digital Forensics & Incident Investigation Center
            </p>
            <h1 className="mt-1 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
              Artifact Acquisition, Host Analysis & Super-Timeline Reconstruction
            </h1>
            <p className="mt-2 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
              Structured DFIR reference covering all 11 forensic disciplines: memory, disk, network,
              Windows/Linux telemetry, Registry, browser, email, mobile, evidence custody, and timeline correlation.
            </p>
          </div>
          <button
            type="button"
            onClick={() =>
              onAskJarvis(
                `Walk me through a forensic investigation checklist for ${activeForensic.title}, including artifact preservation and key indicators.`,
                'incident-response',
              )
            }
            className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300 whitespace-nowrap"
          >
            <Sparkles className="h-3.5 w-3.5" />
            Ask Jarvis DFIR Copilot
          </button>
        </div>

        <div className="mt-8 grid gap-6 lg:grid-cols-12">
          {/* 11 Forensics Disciplines Selector */}
          <div className="space-y-1.5 lg:col-span-4">
            {FORENSICS_DOMAINS.map((dom) => (
              <button
                key={dom.id}
                type="button"
                onClick={() => setSelectedForensicId(dom.id)}
                className={`flex w-full items-center justify-between rounded-xl border px-4 py-3 text-left transition-colors ${
                  dom.id === activeForensic.id
                    ? 'border-cyan-500 bg-cyan-500/10'
                    : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-[#0B1120] dark:hover:border-slate-700'
                }`}
              >
                <div>
                  <p className="text-sm font-semibold text-slate-900 dark:text-white">{dom.title}</p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">{dom.category}</p>
                </div>
                <FileSearch className="h-4 w-4 text-cyan-500 shrink-0" />
              </button>
            ))}
          </div>

          {/* Active Discipline Deep Dive */}
          <div className="space-y-6 lg:col-span-8">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                {activeForensic.category} · Tools: {activeForensic.keyTools.join(' · ')}
              </p>
              <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
                {activeForensic.title}
              </h2>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                {activeForensic.analystGuidance}
              </p>

              <div className="mt-5 grid gap-5 md:grid-cols-2">
                <div>
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                    Primary Artifact Sources
                  </h3>
                  <ul className="mt-2 space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                    {activeForensic.artifactSources.map((src) => (
                      <li key={src}>• {src}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                    Analyst Verification Checklist
                  </h3>
                  <ul className="mt-2 space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
                    {activeForensic.checklist.map((step) => (
                      <li key={step}>• {step}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="mt-5">
                <div className="flex items-center justify-between text-xs">
                  <span className="flex items-center gap-1.5 font-medium text-slate-700 dark:text-slate-300">
                    <Terminal className="h-3.5 w-3.5 text-cyan-500" />
                    Reference Acquisition / Analysis Command
                  </span>
                  <button
                    type="button"
                    onClick={() => copySnippet(activeForensic.id, activeForensic.sampleCommand)}
                    className="inline-flex items-center gap-1 text-cyan-600 hover:underline dark:text-cyan-400"
                  >
                    {copiedKey === activeForensic.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedKey === activeForensic.id ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="mt-2 overflow-x-auto rounded-xl bg-slate-950 p-3.5 font-mono text-xs text-emerald-300">
                  {activeForensic.sampleCommand}
                </pre>
              </div>
            </div>

            {/* Interactive Evidence Chain of Custody Ledger */}
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h3 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                <HardDrive className="h-4 w-4 text-cyan-500" />
                Evidence Chain-of-Custody Ledger (SHA-256)
              </h3>
              <form onSubmit={addEvidenceRecord} className="mt-3 grid gap-2 sm:grid-cols-12">
                <input
                  type="text"
                  required
                  value={newEvidenceItem}
                  onChange={(e) => setNewEvidenceItem(e.target.value)}
                  placeholder="Artifact filename (e.g. dc01_security.evtx)"
                  className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 sm:col-span-5 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
                />
                <input
                  type="text"
                  value={newCollector}
                  onChange={(e) => setNewCollector(e.target.value)}
                  placeholder="Collector name"
                  className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 sm:col-span-4 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
                />
                <button
                  type="submit"
                  className="inline-flex items-center justify-center gap-1 rounded-lg bg-cyan-400 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300 sm:col-span-3"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Hash & Log
                </button>
              </form>
              <div className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
                {evidenceLog.map((ev) => (
                  <div key={ev.id} className="py-3">
                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                      <span className="font-semibold text-slate-900 dark:text-white">
                        {ev.id} · {ev.item}
                      </span>
                      <span className="text-slate-500 dark:text-slate-400">
                        {ev.collector} · {ev.acquiredAt}
                      </span>
                    </div>
                    <p className="mt-1 break-all font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                      SHA-256: {ev.sha256}
                    </p>
                  </div>
                ))}
              </div>
            </div>

            {/* Super-Timeline Sample */}
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Normalized UTC Super-Timeline Analysis
              </h3>
              <div className="mt-3 divide-y divide-slate-100 text-xs dark:divide-slate-800">
                {FORENSIC_TIMELINE_SAMPLE.map((row) => (
                  <div key={row.timestamp} className="grid gap-2 py-2.5 sm:grid-cols-12">
                    <span className="font-mono text-slate-500 sm:col-span-3 dark:text-slate-400">
                      {row.timestamp}
                    </span>
                    <span className="font-medium text-slate-900 sm:col-span-3 dark:text-white">
                      {row.source} ({row.artifact})
                    </span>
                    <span className="text-slate-600 sm:col-span-6 dark:text-slate-300">
                      {row.detail}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      </section>
    );
  }

  // CLOUD SECURITY CENTER VIEW
  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div>
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Cloud & Infrastructure Security Center
          </p>
          <h1 className="mt-1 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            Multi-Cloud, Kubernetes, IaC & Zero-Trust Defense
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            12 enterprise cloud security blueprints covering AWS, Azure, Google Cloud, Docker,
            Kubernetes, Container Supply Chain, Terraform/IaC, CI/CD, Secrets, Compliance, and Zero Trust.
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white px-5 py-3 dark:border-slate-800 dark:bg-[#0B1120]">
          <p className="text-xs text-slate-500 dark:text-slate-400">Verified Posture Checklist</p>
          <p className="mt-0.5 font-mono text-xl font-semibold text-cyan-600 tabular-nums dark:text-cyan-400">
            {verifiedControls.size}/{totalCloudControls} ({cloudPosturePct}%)
          </p>
        </div>
      </div>

      {/* Domain Filter */}
      <div className="mt-6 flex flex-wrap gap-1.5">
        {['All', 'Cloud Provider', 'Containers & K8s', 'DevSecOps & IaC', 'Architecture'].map((d) => (
          <button
            key={d}
            type="button"
            onClick={() => setCloudDomainFilter(d)}
            className={`rounded-lg px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
              cloudDomainFilter === d
                ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                : 'bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-[#0B1120] dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            {d}
          </button>
        ))}
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-12">
        <div className="grid gap-3 sm:grid-cols-2 lg:col-span-5 lg:grid-cols-1">
          {filteredCloudModules.map((mod) => (
            <button
              key={mod.id}
              type="button"
              onClick={() => setSelectedCloudId(mod.id)}
              className={`rounded-2xl border p-4 text-left transition-colors ${
                mod.id === activeCloud.id
                  ? 'border-cyan-500 bg-cyan-500/10'
                  : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-[#0B1120] dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>{mod.domain}</span>
                <Cloud className="h-3.5 w-3.5 text-cyan-500" />
              </div>
              <h2 className="mt-1 font-display text-base font-semibold text-slate-900 dark:text-white">
                {mod.title}
              </h2>
              <p className="mt-1 line-clamp-2 text-xs text-slate-500 dark:text-slate-400">
                {mod.summary}
              </p>
            </button>
          ))}
        </div>

        <div className="lg:col-span-7">
          <div className="sticky top-24 rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
              {activeCloud.domain} · {activeCloud.compliance}
            </p>
            <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
              {activeCloud.title}
            </h2>
            <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
              {activeCloud.summary}
            </p>

            <div className="mt-6">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
                Interactive Hardening Checklist (Click to Verify)
              </h3>
              <div className="mt-3 space-y-2">
                {activeCloud.controls.map((ctrl, idx) => {
                  const key = `${activeCloud.id}:${idx}`;
                  const checked = verifiedControls.has(key);
                  return (
                    <button
                      key={key}
                      type="button"
                      onClick={() => toggleCloudControl(key)}
                      className="flex w-full items-start gap-2.5 rounded-xl border border-slate-200 p-3 text-left text-xs transition-colors hover:border-cyan-500/50 dark:border-slate-800"
                    >
                      {checked ? (
                        <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                      ) : (
                        <Square className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                      )}
                      <span
                        className={
                          checked
                            ? 'text-slate-500 line-through dark:text-slate-400'
                            : 'text-slate-800 dark:text-slate-200'
                        }
                      >
                        {ctrl}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="mt-6">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Policy-as-Code Reference Blueprint
                </span>
                <button
                  type="button"
                  onClick={() => copySnippet(activeCloud.id, activeCloud.policySnippet)}
                  className="inline-flex items-center gap-1 text-cyan-600 hover:underline dark:text-cyan-400"
                >
                  {copiedKey === activeCloud.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedKey === activeCloud.id ? 'Copied' : 'Copy Policy'}
                </button>
              </div>
              <pre className="mt-2 overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs leading-relaxed text-cyan-200">
                {activeCloud.policySnippet}
              </pre>
            </div>

            <button
              type="button"
              onClick={() =>
                onAskJarvis(
                  `Design a production ${activeCloud.title} architecture aligned with ${activeCloud.compliance}, covering IAM boundaries, telemetry, and common misconfigurations to avoid.`,
                  'research',
                )
              }
              className="mt-6 inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
            >
              <Sparkles className="h-3.5 w-3.5" />
              Review {activeCloud.title} Architecture with Jarvis AI
            </button>
          </div>
        </div>
      </div>
    </section>
  );
};
