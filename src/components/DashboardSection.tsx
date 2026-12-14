import React, {useEffect, useState} from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  Calendar,
  CloudSun,
  Cpu,
  GitBranch,
  HardDrive,
  MemoryStick,
  Network,
  Shield,
  ShieldAlert,
} from 'lucide-react';
import {THREAT_ADVISORIES} from '../data/intelligenceData';
import {BLOG_ARTICLES, type SectionId} from '../data/platformData';

const TELEMETRY_SERIES = [
  {time: '00:00', blocked: 1420, inspected: 48200},
  {time: '04:00', blocked: 1180, inspected: 41900},
  {time: '08:00', blocked: 2340, inspected: 64100},
  {time: '12:00', blocked: 3190, inspected: 81400},
  {time: '16:00', blocked: 2890, inspected: 76300},
  {time: '20:00', blocked: 2150, inspected: 58900},
  {time: '23:59', blocked: 1760, inspected: 51200},
];

const VECTOR_SERIES = [
  {vector: 'Credential Stuffing', count: 4120},
  {vector: 'API Scraping', count: 2940},
  {vector: 'TLS Misconfig Probes', count: 1860},
  {vector: 'SQLi / XSS Probes', count: 1520},
  {vector: 'Botnet Scans', count: 3480},
];

const REGIONAL_WEATHER: Record<string, {temp: string; condition: string; humidity: string; hub: string}> = {
  Singapore: {temp: '29°C', condition: 'Partly Cloudy', humidity: '74%', hub: 'AP-SE1 SOC'},
  'San Francisco': {temp: '15°C', condition: 'Coastal Fog', humidity: '68%', hub: 'US-W1 SOC'},
  London: {temp: '9°C', condition: 'Overcast', humidity: '79%', hub: 'EU-W2 SOC'},
  Tokyo: {temp: '12°C', condition: 'Clear Sky', humidity: '52%', hub: 'AP-NE1 SOC'},
};

const GITHUB_ACTIVITY = [
  {repo: 'alx-security/sigma-detections', msg: 'Added KQL & Sigma rules for OAuth device-code abuse', time: '2h ago'},
  {repo: 'alx-security/zero-trust-terraform', msg: 'Enforced IMDSv2 and private egress modules for GCP/AWS', time: '5h ago'},
  {repo: 'alx-security/yara-corpus', msg: 'Validated 14 new memory triage rules against clean OS builds', time: '1d ago'},
];

const UPCOMING_SCHEDULE = [
  {date: 'Dec 15', title: 'Monthly Patch Tuesday Remediation Review', kind: 'Governance'},
  {date: 'Dec 18', title: 'Purple Team Active Directory Detection Drill', kind: 'Operations'},
  {date: 'Dec 22', title: 'Quarterly TLS 1.3 & PKI Certificate Rotation Audit', kind: 'Infrastructure'},
];

interface DashboardSectionProps {
  onNavigate: (section: SectionId) => void;
}

export const DashboardSection: React.FC<DashboardSectionProps> = ({onNavigate}) => {
  const [now, setNow] = useState(() => new Date());
  const [city, setCity] = useState<string>('Singapore');
  const [firewallStrict, setFirewallStrict] = useState(true);
  const [metrics, setMetrics] = useState({
    threatsMitigated: 14930,
    throughputGbps: 42.8,
    cpu: 34,
    ram: 58,
    storage: 46,
  });

  useEffect(() => {
    const timer = window.setInterval(() => {
      setNow(new Date());
      setMetrics((prev) => ({
        threatsMitigated: prev.threatsMitigated + Math.floor(Math.random() * 5),
        throughputGbps: Number((40 + Math.random() * 6.4).toFixed(1)),
        cpu: Math.min(72, Math.max(22, prev.cpu + Math.round((Math.random() - 0.5) * 4))),
        ram: Math.min(78, Math.max(48, prev.ram + Math.round((Math.random() - 0.5) * 2))),
        storage: prev.storage,
      }));
    }, 3000);
    return () => window.clearInterval(timer);
  }, []);

  const weather = REGIONAL_WEATHER[city];

  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      {/* Top Header */}
      <div className="flex flex-col gap-4 border-b border-slate-200 pb-6 md:flex-row md:items-end md:justify-between dark:border-slate-800">
        <div>
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Security Operations Command
          </p>
          <h1 className="mt-1 font-display text-3xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Live SOC Telemetry Dashboard
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-6 text-xs text-slate-600 dark:text-slate-300">
          <div>
            <p className="text-slate-400">Local & UTC Clock</p>
            <p className="mt-0.5 font-mono text-sm font-semibold text-slate-900 tabular-nums dark:text-white">
              {now.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit'})} ·{' '}
              {now.toUTCString().slice(17, 25)} UTC
            </p>
          </div>
          <div>
            <p className="text-slate-400">Firewall Policy</p>
            <button
              type="button"
              onClick={() => setFirewallStrict((s) => !s)}
              className="mt-0.5 font-mono text-sm font-semibold text-emerald-600 hover:underline dark:text-emerald-400"
            >
              {firewallStrict ? 'Strict Zero-Trust Active' : 'Audit Mode Active'}
            </button>
          </div>
        </div>
      </div>

      {/* Primary KPI Row */}
      <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Mitigated Events (24h)</span>
            <Shield className="h-4 w-4 text-cyan-500" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
            {metrics.threatsMitigated.toLocaleString()}
          </p>
          <p className="mt-1 text-xs text-emerald-600 dark:text-emerald-400">
            WAF & Zero-Trust Edge Active
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Inspected Network Speed</span>
            <Network className="h-4 w-4 text-emerald-500" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
            {metrics.throughputGbps} Gbps
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            TLS 1.3 Inspection · 99.99% Uptime
          </p>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Active CISA KEV Alerts</span>
            <ShieldAlert className="h-4 w-4 text-rose-500" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
            {THREAT_ADVISORIES.filter((a) => a.cisaKev).length}
          </p>
          <button
            type="button"
            onClick={() => onNavigate('threats')}
            className="mt-1 text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
          >
            Inspect Advisories
          </button>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>SOC Regional Weather</span>
            <CloudSun className="h-4 w-4 text-amber-500" />
          </div>
          <div className="mt-2 flex items-baseline justify-between">
            <p className="font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
              {weather.temp}
            </p>
            <select
              value={city}
              onChange={(e) => setCity(e.target.value)}
              aria-label="Select SOC city"
              className="rounded-md border border-slate-200 bg-transparent px-2 py-0.5 text-xs text-slate-700 dark:border-slate-700 dark:text-slate-300"
            >
              {Object.keys(REGIONAL_WEATHER).map((c) => (
                <option key={c} value={c} className="bg-slate-900 text-white">
                  {c}
                </option>
              ))}
            </select>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {weather.condition} · {weather.hub}
          </p>
        </div>
      </div>

      {/* Charts & Telemetry Row */}
      <div className="mt-6 grid gap-6 lg:grid-cols-12">
        <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-7 dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Blocked Threat Volume (24-Hour Window)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Aggregated WAF, IDS, and identity protection telemetry
              </p>
            </div>
            <Activity className="h-4 w-4 text-cyan-500" />
          </div>
          <div className="mt-5 h-64 w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} debounce={50}>
              <AreaChart data={TELEMETRY_SERIES}>
                <defs>
                  <linearGradient id="alxCyanGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00E5FF" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#00E5FF" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.14)" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B1120',
                    borderColor: '#1e293b',
                    borderRadius: '12px',
                    fontSize: '12px',
                    color: '#f8fafc',
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="blocked"
                  stroke="#00E5FF"
                  strokeWidth={2}
                  fillOpacity={1}
                  fill="url(#alxCyanGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-5 dark:border-slate-800 dark:bg-[#0B1120]">
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
            Top Mitigated Threat Vectors
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Distribution by detection category across edge clusters
          </p>
          <div className="mt-5 h-64 w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} debounce={50}>
              <BarChart data={VECTOR_SERIES} layout="vertical" margin={{left: 10}}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.14)" />
                <XAxis type="number" stroke="#64748b" fontSize={11} />
                <YAxis type="category" dataKey="vector" stroke="#94a3b8" fontSize={11} width={120} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0B1120',
                    borderColor: '#1e293b',
                    borderRadius: '12px',
                    fontSize: '12px',
                    color: '#f8fafc',
                  }}
                />
                <Bar dataKey="count" fill="#00FF88" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* System Health + Live Attack Map + Calendar */}
      <div className="mt-6 grid gap-6 lg:grid-cols-12">
        {/* Server Health */}
        <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-4 dark:border-slate-800 dark:bg-[#0B1120]">
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
            Cluster Health & Resources
          </h2>
          <div className="mt-5 space-y-4">
            {[
              {label: 'Compute CPU', value: metrics.cpu, icon: <Cpu className="h-4 w-4 text-cyan-500" />, bar: 'bg-cyan-400'},
              {label: 'Memory Allocation', value: metrics.ram, icon: <MemoryStick className="h-4 w-4 text-emerald-500" />, bar: 'bg-emerald-400'},
              {label: 'Encrypted Storage', value: metrics.storage, icon: <HardDrive className="h-4 w-4 text-violet-500" />, bar: 'bg-violet-500'},
            ].map((item) => (
              <div key={item.label}>
                <div className="flex items-center justify-between text-xs">
                  <span className="flex items-center gap-2 text-slate-600 dark:text-slate-300">
                    {item.icon}
                    {item.label}
                  </span>
                  <span className="font-mono font-semibold text-slate-900 tabular-nums dark:text-white">
                    {item.value}%
                  </span>
                </div>
                <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                  <div className={`h-full rounded-full ${item.bar} transition-all duration-500`} style={{width: `${item.value}%`}} />
                </div>
              </div>
            ))}
          </div>

          <div className="mt-6 border-t border-slate-100 pt-4 dark:border-slate-800">
            <h3 className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
              <GitBranch className="h-3.5 w-3.5 text-cyan-500" />
              Recent Detection Engineering Commits
            </h3>
            <ul className="mt-3 space-y-2.5 text-xs">
              {GITHUB_ACTIVITY.map((g, i) => (
                <li key={i} className="text-slate-600 dark:text-slate-400">
                  <span className="font-mono font-medium text-slate-900 dark:text-slate-200">
                    {g.repo}
                  </span>{' '}
                  · {g.time}
                  <p className="mt-0.5 text-slate-500 dark:text-slate-400">{g.msg}</p>
                </li>
              ))}
            </ul>
          </div>
        </div>

        {/* Global Telemetry Attack Map (Clean Vector Visualization) */}
        <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-4 dark:border-slate-800 dark:bg-[#0B1120]">
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
            Regional Edge Mitigation Map
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Active Anycast scrubbing corridors across 6 continents
          </p>
          <div className="mt-4 overflow-hidden rounded-xl border border-slate-200 bg-[#05070D] p-3 dark:border-slate-800">
            <svg viewBox="0 0 400 210" className="h-44 w-full" aria-label="Global edge scrubbing corridors">
              <defs>
                <linearGradient id="arcLine" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stopColor="#00E5FF" stopOpacity="0.2" />
                  <stop offset="50%" stopColor="#00FF88" stopOpacity="0.9" />
                  <stop offset="100%" stopColor="#7C3AED" stopOpacity="0.3" />
                </linearGradient>
              </defs>
              {/* Subtle grid */}
              {[40, 80, 120, 160].map((y) => (
                <line key={y} x1="0" y1={y} x2="400" y2={y} stroke="#1e293b" strokeWidth="0.6" />
              ))}
              {[80, 160, 240, 320].map((x) => (
                <line key={x} x1={x} y1="0" x2={x} y2="210" stroke="#1e293b" strokeWidth="0.6" />
              ))}
              {/* Telemetry arcs */}
              <path d="M 65 75 Q 130 25 198 62" fill="none" stroke="url(#arcLine)" strokeWidth="1.6" />
              <path d="M 198 62 Q 260 40 318 118" fill="none" stroke="url(#arcLine)" strokeWidth="1.6" />
              <path d="M 318 118 Q 345 75 352 72" fill="none" stroke="#00E5FF" strokeWidth="1.2" strokeOpacity="0.7" />
              <path d="M 105 80 Q 130 140 145 162" fill="none" stroke="#7C3AED" strokeWidth="1.2" strokeOpacity="0.75" />
              {/* Regional nodes */}
              {[
                {x: 65, y: 75, label: 'SFO'},
                {x: 105, y: 80, label: 'NYC'},
                {x: 198, y: 62, label: 'FRA'},
                {x: 318, y: 118, label: 'SIN'},
                {x: 352, y: 72, label: 'TYO'},
                {x: 145, y: 162, label: 'GRU'},
              ].map((n) => (
                <g key={n.label}>
                  <circle cx={n.x} cy={n.y} r="4.5" fill="#00E5FF" fillOpacity="0.25" />
                  <circle cx={n.x} cy={n.y} r="2.2" fill="#00FF88" />
                  <text x={n.x + 6} y={n.y + 3} fill="#94a3b8" fontSize="8" fontFamily="JetBrains Mono, monospace">
                    {n.label}
                  </text>
                </g>
              ))}
            </svg>
          </div>
          <div className="mt-4 space-y-2 text-xs">
            {THREAT_ADVISORIES.slice(0, 3).map((adv) => (
              <div key={adv.id} className="flex items-center justify-between border-b border-slate-100 pb-2 last:border-0 dark:border-slate-800/70">
                <span className="truncate font-mono text-slate-700 dark:text-slate-300">
                  {adv.cveId}
                </span>
                <span className="shrink-0 font-mono text-rose-500 tabular-nums">
                  CVSS {adv.cvss.toFixed(1)}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Security Calendar & News */}
        <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-4 dark:border-slate-800 dark:bg-[#0B1120]">
          <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
            <Calendar className="h-4 w-4 text-cyan-500" />
            Operations Calendar
          </h2>
          <ul className="mt-4 space-y-3">
            {UPCOMING_SCHEDULE.map((s) => (
              <li key={s.title} className="flex gap-3 border-b border-slate-100 pb-3 last:border-0 dark:border-slate-800/70">
                <span className="w-14 shrink-0 font-mono text-xs font-semibold text-cyan-600 dark:text-cyan-400">
                  {s.date}
                </span>
                <div>
                  <p className="text-xs font-medium text-slate-900 dark:text-white">{s.title}</p>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">{s.kind}</p>
                </div>
              </li>
            ))}
          </ul>

          <div className="mt-5 border-t border-slate-100 pt-4 dark:border-slate-800">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                Latest Security Briefings
              </h3>
              <button
                type="button"
                onClick={() => onNavigate('blog')}
                className="text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
              >
                All Articles
              </button>
            </div>
            <ul className="mt-3 space-y-2 text-xs">
              {BLOG_ARTICLES.slice(0, 3).map((b) => (
                <li key={b.id}>
                  <button
                    type="button"
                    onClick={() => onNavigate('blog')}
                    className="text-left text-slate-600 hover:text-cyan-500 dark:text-slate-300"
                  >
                    {b.title}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
};
