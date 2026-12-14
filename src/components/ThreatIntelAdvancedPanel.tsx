import React, {useMemo, useState} from 'react';
import {
  Bug,
  Calculator,
  Database,
  Search,
  ShieldAlert,
  Sparkles,
  Wrench,
} from 'lucide-react';
import {
  CAPEC_DATABASE,
  CWE_DATABASE,
  IOC_DATABASE,
  MALWARE_FAMILIES,
  PATCH_MANAGEMENT_ITEMS,
  RANSOMWARE_TRACKER,
} from '../data/socIntelData';

interface ThreatIntelAdvancedPanelProps {
  onAskJarvis: (prompt: string, mode?: string) => void;
}

type IntelSubTab = 'cvss' | 'cwe-capec' | 'malware' | 'patches';

export const ThreatIntelAdvancedPanel: React.FC<ThreatIntelAdvancedPanelProps> = ({
  onAskJarvis,
}) => {
  const [subTab, setSubTab] = useState<IntelSubTab>('cvss');
  const [cweSearch, setCweSearch] = useState('');

  // Real CVSS v3.1 Base Score interactive parameters
  const [av, setAv] = useState<'N' | 'A' | 'L' | 'P'>('N');
  const [ac, setAc] = useState<'L' | 'H'>('L');
  const [pr, setPr] = useState<'N' | 'L' | 'H'>('N');
  const [ui, setUi] = useState<'N' | 'R'>('N');
  const [scope, setScope] = useState<'U' | 'C'>('U');
  const [conf, setConf] = useState<'H' | 'L' | 'N'>('H');
  const [integ, setInteg] = useState<'H' | 'L' | 'N'>('H');
  const [avail, setAvail] = useState<'H' | 'L' | 'N'>('H');
  const [epssInput, setEpssInput] = useState(0.74);

  const cvssResult = useMemo(() => {
    const avMap = {N: 0.85, A: 0.62, L: 0.55, P: 0.2};
    const acMap = {L: 0.77, H: 0.44};
    const prMapUnchanged = {N: 0.85, L: 0.62, H: 0.27};
    const prMapChanged = {N: 0.85, L: 0.68, H: 0.5};
    const uiMap = {N: 0.85, R: 0.62};
    const ciaMap = {H: 0.56, L: 0.22, N: 0};

    const iss = 1 - (1 - ciaMap[conf]) * (1 - ciaMap[integ]) * (1 - ciaMap[avail]);
    const impact =
      scope === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
    const prWeight = scope === 'U' ? prMapUnchanged[pr] : prMapChanged[pr];
    const exploitability = 8.22 * avMap[av] * acMap[ac] * prWeight * uiMap[ui];

    let score = 0;
    if (impact > 0) {
      const raw =
        scope === 'U'
          ? Math.min(impact + exploitability, 10)
          : Math.min(1.08 * (impact + exploitability), 10);
      score = Math.ceil(raw * 10) / 10;
    }

    const rating =
      score === 0
        ? 'None'
        : score < 4
          ? 'Low'
          : score < 7
            ? 'Medium'
            : score < 9
              ? 'High'
              : 'Critical';

    const vector = `CVSS:3.1/AV:${av}/AC:${ac}/PR:${pr}/UI:${ui}/S:${scope}/C:${conf}/I:${integ}/A:${avail}`;
    return {score, rating, vector};
  }, [av, ac, pr, ui, scope, conf, integ, avail]);

  const filteredCwe = useMemo(() => {
    const q = cweSearch.trim().toLowerCase();
    if (!q) return CWE_DATABASE;
    return CWE_DATABASE.filter(
      (c) =>
        c.id.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.category.toLowerCase().includes(q),
    );
  }, [cweSearch]);

  const filteredCapec = useMemo(() => {
    const q = cweSearch.trim().toLowerCase();
    if (!q) return CAPEC_DATABASE;
    return CAPEC_DATABASE.filter(
      (c) =>
        c.id.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.relatedCwe.toLowerCase().includes(q),
    );
  }, [cweSearch]);

  return (
    <div className="mt-10 rounded-3xl border border-slate-200 bg-white p-6 lg:p-8 dark:border-slate-800 dark:bg-[#0B1120]">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div>
          <p className="text-xs font-medium text-cyan-600 dark:text-cyan-400">
            Advanced Threat Intelligence Workbench
          </p>
          <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
            CVSS/EPSS Scoring, CWE/CAPEC, Malware & Patch Governance
          </h2>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {[
            {id: 'cvss' as IntelSubTab, label: 'CVSS v3.1 & EPSS', icon: <Calculator className="h-3.5 w-3.5" />},
            {id: 'cwe-capec' as IntelSubTab, label: 'CWE & CAPEC', icon: <Database className="h-3.5 w-3.5" />},
            {id: 'malware' as IntelSubTab, label: 'Malware & Ransomware', icon: <Bug className="h-3.5 w-3.5" />},
            {id: 'patches' as IntelSubTab, label: 'IOC & Patch Tracker', icon: <Wrench className="h-3.5 w-3.5" />},
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSubTab(t.id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                subTab === t.id
                  ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                  : 'bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-[#05070D] dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              {t.icon}
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* CVSS v3.1 & EPSS CALCULATOR */}
      {subTab === 'cvss' && (
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          <div className="grid gap-4 sm:grid-cols-2 lg:col-span-8">
            {[
              {
                label: 'Attack Vector (AV)',
                value: av,
                onChange: (v: string) => setAv(v as 'N' | 'A' | 'L' | 'P'),
                options: [
                  {k: 'N', l: 'Network'},
                  {k: 'A', l: 'Adjacent'},
                  {k: 'L', l: 'Local'},
                  {k: 'P', l: 'Physical'},
                ],
              },
              {
                label: 'Attack Complexity (AC)',
                value: ac,
                onChange: (v: string) => setAc(v as 'L' | 'H'),
                options: [
                  {k: 'L', l: 'Low'},
                  {k: 'H', l: 'High'},
                ],
              },
              {
                label: 'Privileges Required (PR)',
                value: pr,
                onChange: (v: string) => setPr(v as 'N' | 'L' | 'H'),
                options: [
                  {k: 'N', l: 'None'},
                  {k: 'L', l: 'Low'},
                  {k: 'H', l: 'High'},
                ],
              },
              {
                label: 'User Interaction (UI)',
                value: ui,
                onChange: (v: string) => setUi(v as 'N' | 'R'),
                options: [
                  {k: 'N', l: 'None'},
                  {k: 'R', l: 'Required'},
                ],
              },
              {
                label: 'Scope (S)',
                value: scope,
                onChange: (v: string) => setScope(v as 'U' | 'C'),
                options: [
                  {k: 'U', l: 'Unchanged'},
                  {k: 'C', l: 'Changed'},
                ],
              },
              {
                label: 'Confidentiality Impact (C)',
                value: conf,
                onChange: (v: string) => setConf(v as 'H' | 'L' | 'N'),
                options: [
                  {k: 'H', l: 'High'},
                  {k: 'L', l: 'Low'},
                  {k: 'N', l: 'None'},
                ],
              },
              {
                label: 'Integrity Impact (I)',
                value: integ,
                onChange: (v: string) => setInteg(v as 'H' | 'L' | 'N'),
                options: [
                  {k: 'H', l: 'High'},
                  {k: 'L', l: 'Low'},
                  {k: 'N', l: 'None'},
                ],
              },
              {
                label: 'Availability Impact (A)',
                value: avail,
                onChange: (v: string) => setAvail(v as 'H' | 'L' | 'N'),
                options: [
                  {k: 'H', l: 'High'},
                  {k: 'L', l: 'Low'},
                  {k: 'N', l: 'None'},
                ],
              },
            ].map((metric) => (
              <div
                key={metric.label}
                className="rounded-xl border border-slate-200 p-3.5 dark:border-slate-800"
              >
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  {metric.label}
                </p>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {metric.options.map((opt) => (
                    <button
                      key={opt.k}
                      type="button"
                      onClick={() => metric.onChange(opt.k)}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                        metric.value === opt.k
                          ? 'bg-cyan-400 text-slate-950'
                          : 'bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-slate-900 dark:text-slate-400'
                      }`}
                    >
                      {opt.l}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-slate-50 p-5 lg:col-span-4 dark:border-slate-800 dark:bg-[#05070D]">
            <div>
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                CVSS v3.1 Base Score
              </p>
              <div className="mt-2 flex items-baseline gap-3">
                <span className="font-mono text-4xl font-semibold text-slate-900 tabular-nums dark:text-white">
                  {cvssResult.score.toFixed(1)}
                </span>
                <span
                  className={`text-sm font-semibold ${
                    cvssResult.rating === 'Critical'
                      ? 'text-rose-500'
                      : cvssResult.rating === 'High'
                        ? 'text-amber-500'
                        : cvssResult.rating === 'Medium'
                          ? 'text-cyan-500'
                          : 'text-emerald-500'
                  }`}
                >
                  {cvssResult.rating}
                </span>
              </div>
              <p className="mt-2 break-all font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                {cvssResult.vector}
              </p>

              <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    EPSS 30-Day Exploitation Probability
                  </span>
                  <span className="font-mono font-semibold text-cyan-600 tabular-nums dark:text-cyan-400">
                    {Math.round(epssInput * 100)}%
                  </span>
                </div>
                <input
                  type="range"
                  min={0.01}
                  max={0.99}
                  step={0.01}
                  value={epssInput}
                  onChange={(e) => setEpssInput(Number(e.target.value))}
                  className="mt-2 w-full accent-cyan-400"
                />
                <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                  Prioritization Verdict:{' '}
                  <strong className="text-slate-900 dark:text-white">
                    {cvssResult.score >= 7 && epssInput >= 0.5
                      ? 'Emergency Patch (48h SLA)'
                      : cvssResult.score >= 7
                        ? 'Scheduled High Priority (7d SLA)'
                        : 'Standard Maintenance Window (30d)'}
                  </strong>
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() =>
                onAskJarvis(
                  `Evaluate risk and remediation priorities for vector ${cvssResult.vector} (Base Score ${cvssResult.score.toFixed(1)}, ${cvssResult.rating}) with an EPSS probability of ${Math.round(epssInput * 100)}%.`,
                  'risk-assessment',
                )
              }
              className="mt-5 inline-flex items-center justify-center gap-1.5 rounded-xl bg-cyan-400 px-4 py-2.5 text-xs font-semibold text-slate-950 hover:bg-cyan-300"
            >
              <Sparkles className="h-3.5 w-3.5" />
              Generate Risk Assessment with Jarvis
            </button>
          </div>
        </div>
      )}

      {/* CWE & CAPEC DATABASES */}
      {subTab === 'cwe-capec' && (
        <div className="mt-6 space-y-5">
          <div className="relative max-w-md">
            <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={cweSearch}
              onChange={(e) => setCweSearch(e.target.value)}
              placeholder="Search CWE ID, weakness, or CAPEC pattern..."
              className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pr-3 pl-9 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
            />
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                CWE Weakness Catalog
              </h3>
              <div className="mt-3 space-y-3">
                {filteredCwe.map((cwe) => (
                  <div
                    key={cwe.id}
                    className="rounded-xl border border-slate-200 p-4 dark:border-slate-800"
                  >
                    <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                      {cwe.id} · {cwe.category} · {cwe.prevalence}
                    </p>
                    <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">
                      {cwe.name}
                    </p>
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{cwe.summary}</p>
                    <p className="mt-2 text-xs text-emerald-700 dark:text-emerald-400">
                      Mitigation: {cwe.mitigation}
                    </p>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                CAPEC Attack Pattern Database
              </h3>
              <div className="mt-3 space-y-3">
                {filteredCapec.map((cap) => (
                  <div
                    key={cap.id}
                    className="rounded-xl border border-slate-200 p-4 dark:border-slate-800"
                  >
                    <p className="font-mono text-xs text-violet-600 dark:text-violet-400">
                      {cap.id} · Maps to {cap.relatedCwe} · Severity: {cap.severity}
                    </p>
                    <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">
                      {cap.name}
                    </p>
                    <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{cap.summary}</p>
                    <p className="mt-2 text-xs text-cyan-700 dark:text-cyan-400">
                      Defense: {cap.defense}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* MALWARE FAMILIES & RANSOMWARE TRACKER */}
      {subTab === 'malware' && (
        <div className="mt-6 grid gap-6 lg:grid-cols-2">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Malware Family Defensive Profiles
            </h3>
            <div className="mt-3 space-y-3">
              {MALWARE_FAMILIES.map((m) => (
                <div
                  key={m.id}
                  className="rounded-xl border border-slate-200 p-4 dark:border-slate-800"
                >
                  <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                    {m.type} · {m.platform} · Observed {m.firstObserved}
                  </p>
                  <h4 className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">
                    {m.name}
                  </h4>
                  <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
                    Detection Focus: {m.detectionFocus}
                  </p>
                  <p className="mt-1.5 text-xs text-emerald-700 dark:text-emerald-400">
                    Hardening: {m.mitigation}
                  </p>
                </div>
              ))}
            </div>
          </div>

          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Ransomware Ecosystem Tracker
            </h3>
            <div className="mt-3 space-y-3">
              {RANSOMWARE_TRACKER.map((rw) => (
                <div
                  key={rw.id}
                  className="rounded-xl border border-slate-200 p-4 dark:border-slate-800"
                >
                  <div className="flex items-center justify-between font-mono text-xs">
                    <span className="font-semibold text-slate-900 dark:text-white">{rw.name}</span>
                    <span
                      className={
                        rw.status === 'Active'
                          ? 'text-rose-600 dark:text-rose-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }
                    >
                      {rw.status}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    Sectors: {rw.targetSectors.join(' · ')}
                  </p>
                  <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-300">
                    Initial Access: {rw.initialAccess}
                  </p>
                  <p className="mt-1.5 text-xs text-cyan-700 dark:text-cyan-400">
                    Defense Priority: {rw.defensePriority}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* IOC & PATCH MANAGEMENT TRACKER */}
      {subTab === 'patches' && (
        <div className="mt-6 space-y-6">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Enterprise Patch Management Tracking
            </h3>
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <tr>
                    <th className="py-2.5 pr-4 font-medium">Vendor & Product</th>
                    <th className="py-2.5 pr-4 font-medium">CVE</th>
                    <th className="py-2.5 pr-4 font-medium">SLA Target</th>
                    <th className="py-2.5 pr-4 font-medium">Fleet Coverage</th>
                    <th className="py-2.5 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {PATCH_MANAGEMENT_ITEMS.map((p) => (
                    <tr key={p.id}>
                      <td className="py-3 pr-4">
                        <p className="font-medium text-slate-900 dark:text-white">{p.product}</p>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400">
                          {p.vendor} · Released {p.releaseDate}
                        </p>
                      </td>
                      <td className="py-3 pr-4 font-mono text-cyan-600 dark:text-cyan-400">{p.cve}</td>
                      <td className="py-3 pr-4 text-slate-600 dark:text-slate-300">{p.slaTarget}</td>
                      <td className="py-3 pr-4 font-mono tabular-nums text-slate-900 dark:text-white">
                        {p.fleetCoverage}%
                      </td>
                      <td className="py-3">
                        <span
                          className={
                            p.status === 'Deployed'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : p.status === 'Rolling Out'
                                ? 'text-cyan-600 dark:text-cyan-400'
                                : 'text-amber-600 dark:text-amber-400'
                          }
                        >
                          {p.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="border-t border-slate-200 pt-5 dark:border-slate-800">
            <h3 className="flex items-center gap-2 font-display text-base font-semibold text-slate-900 dark:text-white">
              <ShieldAlert className="h-4 w-4 text-rose-500" />
              Active Indicators of Compromise (IOC Feed)
            </h3>
            <div className="mt-3 grid gap-3 md:grid-cols-2">
              {IOC_DATABASE.map((ioc) => (
                <div
                  key={ioc.id}
                  className="rounded-xl border border-slate-200 p-3.5 text-xs dark:border-slate-800"
                >
                  <p className="font-mono text-cyan-600 dark:text-cyan-400">
                    {ioc.type} · {ioc.mitre} · First Seen {ioc.firstSeen}
                  </p>
                  <p className="mt-1 break-all font-mono font-semibold text-slate-900 dark:text-white">
                    {ioc.indicator}
                  </p>
                  <p className="mt-1 text-slate-500 dark:text-slate-400">{ioc.recommendation}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
