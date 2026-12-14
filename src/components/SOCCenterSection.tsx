import React, {useEffect, useMemo, useState} from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  Clock,
  Copy,
  Cpu,
  Crosshair,
  FileCode2,
  Flame,
  FolderKanban,
  Globe,
  HardDrive,
  MemoryStick,
  Plus,
  Search,
  Server,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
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
import {THREAT_ADVISORIES} from '../data/intelligenceData';
import {
  DETECTION_RULES,
  HUNTING_QUERIES,
  IOC_DATABASE,
  MITRE_NAVIGATOR_MATRIX,
} from '../data/socIntelData';
import {FORENSIC_TIMELINE_SAMPLE} from '../data/centersData';
import type {SectionId} from '../data/platformData';
import {authFetch} from '../lib/firebase';

export interface SocCaseItem {
  id: number;
  caseCode: string;
  title: string;
  severity: string;
  status: string;
  assignee: string;
  iocSummary: string;
  mitreTactic: string;
  notes: string;
  createdAt?: string;
}

interface SOCCenterSectionProps {
  onNavigate: (section: SectionId) => void;
  onAskJarvis: (prompt: string, mode?: string) => void;
  isAuthenticated: boolean;
  initialCases?: SocCaseItem[];
}

const TELEMETRY_SERIES = [
  {time: '00:00', blocked: 420, inspected: 12400},
  {time: '04:00', blocked: 380, inspected: 11200},
  {time: '08:00', blocked: 690, inspected: 19800},
  {time: '12:00', blocked: 940, inspected: 28400},
  {time: '16:00', blocked: 810, inspected: 25900},
  {time: '20:00', blocked: 615, inspected: 21300},
  {time: '23:59', blocked: 530, inspected: 16700},
];

const VECTOR_SERIES = [
  {vector: 'Credential Stuffing', count: 1840},
  {vector: 'SQLi / Injection', count: 960},
  {vector: 'API Rate Abuse', count: 1420},
  {vector: 'Botnet Scans', count: 2190},
  {vector: 'TLS Downgrade', count: 310},
];

const LIVE_ALERTS = [
  {
    id: 'ALT-9021',
    time: '2m ago',
    severity: 'Critical',
    title: 'Edge VPN Impossible-Travel Refresh Token Replay',
    source: 'Identity Provider · US-East / EU-Central',
    tactic: 'Defense Evasion',
    ioc: '198.51.100.42',
  },
  {
    id: 'ALT-9018',
    time: '9m ago',
    severity: 'High',
    title: 'Encoded Shell Pipeline Spawned from Web Worker',
    source: 'Linux Auditd · prod-api-04',
    tactic: 'Execution',
    ioc: 'T1059 · /usr/sbin/nginx -> /bin/bash',
  },
  {
    id: 'ALT-9012',
    time: '21m ago',
    severity: 'High',
    title: 'Kubernetes ServiceAccount Token Read by Non-System Binary',
    source: 'Cilium eBPF · k8s-payments-02',
    tactic: 'Credential Access',
    ioc: '/var/run/secrets/kubernetes.io/serviceaccount/token',
  },
  {
    id: 'ALT-9004',
    time: '44m ago',
    severity: 'Medium',
    title: 'Automated Port Sweep Detected from External Scanner ASN',
    source: 'Perimeter Firewall · Edge-SG',
    tactic: 'Reconnaissance',
    ioc: '203.0.113.88',
  },
];

const LOCAL_CASES_KEY = 'alx_soc_cases_v1';

const DEFAULT_CASES: SocCaseItem[] = [
  {
    id: 101,
    caseCode: 'INC-2026-4410',
    title: 'Investigate Perimeter SSL VPN Session Replay Anomaly',
    severity: 'Critical',
    status: 'Investigating',
    assignee: 'SOC Tier 2 · Elena Vance',
    iocSummary: '198.51.100.42 · Unmanaged client fingerprint',
    mitreTactic: 'Defense Evasion',
    notes: 'Tokens revoked; validating MFA step-up policy across gateway cluster.',
  },
  {
    id: 102,
    caseCode: 'INC-2026-4398',
    title: 'Verify Unapproved Cloud Storage ACL Drift on Staging Bucket',
    severity: 'High',
    status: 'Contained',
    assignee: 'Cloud SecOps · Marcus Chen',
    iocSummary: 'PutBucketAcl · Terraform drift outside CI role',
    mitreTactic: 'Exfiltration',
    notes: 'Public ACL reverted automatically via SCP guardrail; reviewing IAM audit trail.',
  },
];

type SocTab = 'overview' | 'cases' | 'hunting' | 'rules' | 'mitre';
type WidgetId = 'charts' | 'health' | 'timeline';

export const SOCCenterSection: React.FC<SOCCenterSectionProps> = ({
  onNavigate,
  onAskJarvis,
  isAuthenticated,
  initialCases,
}) => {
  const [tab, setTab] = useState<SocTab>('overview');
  const [clock, setClock] = useState(() => new Date());
  const [metrics, setMetrics] = useState({
    threatsBlocked: 48291,
    networkGbps: 14.8,
    cpu: 31,
    ram: 58,
    storage: 44,
    riskScore: 18,
  });

  // Customizable widget order (drag-and-drop or reorder buttons)
  const [widgetOrder, setWidgetOrder] = useState<WidgetId[]>(['charts', 'health', 'timeline']);
  const [draggedWidget, setDraggedWidget] = useState<WidgetId | null>(null);

  // SOC Cases
  const [cases, setCases] = useState<SocCaseItem[]>(() => {
    if (initialCases && initialCases.length > 0) return initialCases;
    try {
      const saved = JSON.parse(localStorage.getItem(LOCAL_CASES_KEY) || 'null');
      return Array.isArray(saved) && saved.length > 0 ? saved : DEFAULT_CASES;
    } catch {
      return DEFAULT_CASES;
    }
  });
  const [newCaseTitle, setNewCaseTitle] = useState('');
  const [newCaseSeverity, setNewCaseSeverity] = useState('High');
  const [newCaseTactic, setNewCaseTactic] = useState('Initial Access');
  const [newCaseIoc, setNewCaseIoc] = useState('');
  const [creatingCase, setCreatingCase] = useState(false);

  // Rules & IOC filters
  const [ruleFormat, setRuleFormat] = useState<'All' | 'Sigma' | 'YARA'>('All');
  const [iocQuery, setIocQuery] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [selectedMitre, setSelectedMitre] = useState<{
    tactic: string;
    id: string;
    name: string;
    coverage: string;
    detections: number;
  } | null>(null);

  useEffect(() => {
    if (initialCases && initialCases.length > 0) {
      setCases(initialCases);
    }
  }, [initialCases]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setClock(new Date());
      setMetrics((prev) => ({
        threatsBlocked: prev.threatsBlocked + Math.floor(Math.random() * 5) + 1,
        networkGbps: Number(
          Math.max(10.2, Math.min(24.5, prev.networkGbps + (Math.random() - 0.5) * 0.6)).toFixed(1),
        ),
        cpu: Math.max(18, Math.min(68, prev.cpu + Math.round((Math.random() - 0.5) * 4))),
        ram: Math.max(46, Math.min(76, prev.ram + Math.round((Math.random() - 0.5) * 2))),
        storage: prev.storage,
        riskScore: Math.max(12, Math.min(34, prev.riskScore + Math.round((Math.random() - 0.5) * 2))),
      }));
    }, 3000);
    return () => window.clearInterval(timer);
  }, []);

  const filteredRules = useMemo(
    () => DETECTION_RULES.filter((r) => ruleFormat === 'All' || r.format === ruleFormat),
    [ruleFormat],
  );

  const filteredIocs = useMemo(() => {
    const q = iocQuery.trim().toLowerCase();
    if (!q) return IOC_DATABASE;
    return IOC_DATABASE.filter(
      (i) =>
        i.indicator.toLowerCase().includes(q) ||
        i.family.toLowerCase().includes(q) ||
        i.type.toLowerCase().includes(q) ||
        i.mitre.toLowerCase().includes(q),
    );
  }, [iocQuery]);

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId(null), 1500);
  };

  const moveWidget = (id: WidgetId, dir: -1 | 1) => {
    setWidgetOrder((prev) => {
      const idx = prev.indexOf(id);
      const target = idx + dir;
      if (idx < 0 || target < 0 || target >= prev.length) return prev;
      const copy = [...prev];
      [copy[idx], copy[target]] = [copy[target], copy[idx]];
      return copy;
    });
  };

  const handleDropWidget = (targetId: WidgetId) => {
    if (!draggedWidget || draggedWidget === targetId) return;
    setWidgetOrder((prev) => {
      const from = prev.indexOf(draggedWidget);
      const to = prev.indexOf(targetId);
      if (from < 0 || to < 0) return prev;
      const next = [...prev];
      next.splice(from, 1);
      next.splice(to, 0, draggedWidget);
      return next;
    });
    setDraggedWidget(null);
  };

  const createCase = async (payload: {
    title: string;
    severity: string;
    mitreTactic: string;
    iocSummary: string;
  }) => {
    if (!payload.title.trim()) return;
    setCreatingCase(true);
    try {
      if (isAuthenticated) {
        const res = await authFetch('/api/soc/cases', {
          method: 'POST',
          body: JSON.stringify({
            ...payload,
            status: 'Investigating',
            assignee: 'SOC Tier 2',
            notes: 'Opened from ALX SOC Operations Center.',
          }),
        });
        if (res.ok) {
          const data = await res.json();
          if (data.caseItem) {
            setCases((prev) => [data.caseItem, ...prev]);
            return;
          }
        }
      }
      const localItem: SocCaseItem = {
        id: Date.now(),
        caseCode: `INC-2026-${Math.floor(1000 + Math.random() * 9000)}`,
        title: payload.title.trim(),
        severity: payload.severity,
        status: 'Investigating',
        assignee: 'SOC Tier 2',
        iocSummary: payload.iocSummary,
        mitreTactic: payload.mitreTactic,
        notes: 'Created from SOC triage console.',
      };
      const updated = [localItem, ...cases];
      setCases(updated);
      localStorage.setItem(LOCAL_CASES_KEY, JSON.stringify(updated));
    } finally {
      setCreatingCase(false);
    }
  };

  const updateCaseStatus = async (id: number, status: string) => {
    const updated = cases.map((c) => (c.id === id ? {...c, status} : c));
    setCases(updated);
    if (isAuthenticated) {
      await authFetch(`/api/soc/cases/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({status}),
      }).catch(() => {});
    } else {
      localStorage.setItem(LOCAL_CASES_KEY, JSON.stringify(updated));
    }
  };

  const removeCase = async (id: number) => {
    const updated = cases.filter((c) => c.id !== id);
    setCases(updated);
    if (isAuthenticated) {
      await authFetch(`/api/soc/cases/${id}`, {method: 'DELETE'}).catch(() => {});
    } else {
      localStorage.setItem(LOCAL_CASES_KEY, JSON.stringify(updated));
    }
  };

  const severityText = (sev: string) => {
    if (sev === 'Critical') return 'text-rose-600 dark:text-rose-400';
    if (sev === 'High') return 'text-amber-600 dark:text-amber-400';
    if (sev === 'Medium') return 'text-cyan-600 dark:text-cyan-400';
    return 'text-emerald-600 dark:text-emerald-400';
  };

  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div>
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Security Operations Center (SOC 2.0)
          </p>
          <h1 className="mt-1 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            Enterprise Telemetry, Detection & Incident Command
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Unified SOC operations combining real-time analytics, incident case tracking, proactive
            threat hunting, Sigma & YARA libraries, and MITRE ATT&CK defensive coverage.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-xs text-slate-500 dark:text-slate-400">
          <span className="flex items-center gap-1.5 font-mono tabular-nums">
            <Clock className="h-3.5 w-3.5 text-cyan-500" />
            {clock.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit'})} UTC
          </span>
          <span aria-hidden="true">·</span>
          <span className="font-mono text-emerald-600 dark:text-emerald-400">
            Risk Index: {metrics.riskScore}/100 (Low)
          </span>
        </div>
      </div>

      {/* SOC Workspace Tabs */}
      <div className="mt-6 flex flex-wrap gap-1.5 border-b border-slate-200 pb-4 dark:border-slate-800">
        {[
          {id: 'overview' as SocTab, label: 'Real-Time Dashboard', icon: <Activity className="h-3.5 w-3.5" />},
          {id: 'cases' as SocTab, label: `Alerts & Cases (${cases.length})`, icon: <FolderKanban className="h-3.5 w-3.5" />},
          {id: 'hunting' as SocTab, label: 'Threat Hunting & IOCs', icon: <Crosshair className="h-3.5 w-3.5" />},
          {id: 'rules' as SocTab, label: 'Sigma & YARA Library', icon: <FileCode2 className="h-3.5 w-3.5" />},
          {id: 'mitre' as SocTab, label: 'MITRE ATT&CK Navigator', icon: <ShieldCheck className="h-3.5 w-3.5" />},
        ].map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
              tab === item.id
                ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                : 'bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-[#0B1120] dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            {item.icon}
            {item.label}
          </button>
        ))}
      </div>

      {/* TAB 1: REAL-TIME DASHBOARD WITH REORDERABLE WIDGETS */}
      {tab === 'overview' && (
        <div className="mt-6 space-y-6">
          {/* Top KPI Row */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>Firewall & Zero-Trust Edge</span>
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
              </div>
              <p className="mt-3 font-display text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
                Enforcing
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                WAF + mTLS + eBPF Guardrails Active
              </p>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>Threats Mitigated (24h)</span>
                <Flame className="h-4 w-4 text-rose-500" />
              </div>
              <p className="mt-3 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
                {metrics.threatsBlocked.toLocaleString()}
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                99.94% automated edge mitigation
              </p>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>Inspected Throughput</span>
                <Activity className="h-4 w-4 text-cyan-500" />
              </div>
              <p className="mt-3 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
                {metrics.networkGbps} Gbps
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                TLS 1.3 zero-copy telemetry
              </p>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                <span>Active SOC Cases</span>
                <Server className="h-4 w-4 text-violet-500" />
              </div>
              <p className="mt-3 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
                {cases.filter((c) => c.status !== 'Resolved').length} Open
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Mean triage latency: 6.4 min
              </p>
            </div>
          </div>

          <p className="text-xs text-slate-500 dark:text-slate-400">
            Workspace customization: drag any panel below or use the arrow buttons to reorder your SOC layout.
          </p>

          {widgetOrder.map((wid, idx) => (
            <div
              key={wid}
              draggable
              onDragStart={() => setDraggedWidget(wid)}
              onDragOver={(e) => e.preventDefault()}
              onDrop={() => handleDropWidget(wid)}
              className="rounded-2xl border border-slate-200/80 bg-white/40 p-1 transition-colors dark:border-slate-800/80 dark:bg-[#0B1120]/30"
            >
              <div className="flex items-center justify-between px-4 py-2 text-xs text-slate-500 dark:text-slate-400">
                <span className="font-medium">
                  {wid === 'charts'
                    ? 'Panel: Threat Volume & Mitigated Vector Analytics'
                    : wid === 'health'
                      ? 'Panel: Cluster Resources, Regional Edge & Priority CVEs'
                      : 'Panel: Security Event Timeline'}
                </span>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    disabled={idx === 0}
                    onClick={() => moveWidget(wid, -1)}
                    aria-label="Move panel up"
                    className="rounded p-1 hover:bg-slate-200 disabled:opacity-30 dark:hover:bg-slate-800"
                  >
                    <ArrowUp className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    disabled={idx === widgetOrder.length - 1}
                    onClick={() => moveWidget(wid, 1)}
                    aria-label="Move panel down"
                    className="rounded p-1 hover:bg-slate-200 disabled:opacity-30 dark:hover:bg-slate-800"
                  >
                    <ArrowDown className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {wid === 'charts' && (
                <div className="grid gap-6 p-3 lg:grid-cols-12">
                  <div className="min-w-0 rounded-xl border border-slate-200 bg-white p-5 lg:col-span-7 dark:border-slate-800 dark:bg-[#0B1120]">
                    <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                      Blocked Threat Volume (24-Hour Window)
                    </h2>
                    <div className="mt-4 h-60 w-full min-w-0">
                      <ResponsiveContainer width="100%" height="100%" minWidth={0} debounce={50}>
                        <AreaChart data={TELEMETRY_SERIES}>
                          <defs>
                            <linearGradient id="socCyanGrad" x1="0" y1="0" x2="0" y2="1">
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
                              borderRadius: '10px',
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
                            fill="url(#socCyanGrad)"
                          />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                  </div>

                  <div className="min-w-0 rounded-xl border border-slate-200 bg-white p-5 lg:col-span-5 dark:border-slate-800 dark:bg-[#0B1120]">
                    <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                      Top Mitigated Threat Vectors
                    </h2>
                    <div className="mt-4 h-60 w-full min-w-0">
                      <ResponsiveContainer width="100%" height="100%" minWidth={0} debounce={50}>
                        <BarChart data={VECTOR_SERIES} layout="vertical" margin={{left: 10}}>
                          <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.14)" />
                          <XAxis type="number" stroke="#64748b" fontSize={11} />
                          <YAxis type="category" dataKey="vector" stroke="#94a3b8" fontSize={11} width={115} />
                          <Tooltip
                            contentStyle={{
                              backgroundColor: '#0B1120',
                              borderColor: '#1e293b',
                              borderRadius: '10px',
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
              )}

              {wid === 'health' && (
                <div className="grid gap-6 p-3 lg:grid-cols-12">
                  <div className="rounded-xl border border-slate-200 bg-white p-5 lg:col-span-4 dark:border-slate-800 dark:bg-[#0B1120]">
                    <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                      Cluster Health & Resources
                    </h2>
                    <div className="mt-4 space-y-4">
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
                            <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                              {item.value}%
                            </span>
                          </div>
                          <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                            <div className={`h-full rounded-full transition-all duration-500 ${item.bar}`} style={{width: `${item.value}%`}} />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-200 bg-white p-5 lg:col-span-4 dark:border-slate-800 dark:bg-[#0B1120]">
                    <div className="flex items-center justify-between">
                      <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                        Regional Edge Posture
                      </h2>
                      <Globe className="h-4 w-4 text-cyan-500" />
                    </div>
                    <div className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
                      {[
                        {region: 'US-East · Ashburn', load: '4.8 Gbps', status: 'Nominal'},
                        {region: 'EU-Central · Frankfurt', load: '3.9 Gbps', status: 'Nominal'},
                        {region: 'AP-Southeast · Singapore', load: '3.6 Gbps', status: 'Elevated Scans'},
                        {region: 'AP-Northeast · Tokyo', load: '2.5 Gbps', status: 'Nominal'},
                      ].map((r) => (
                        <div key={r.region} className="flex items-center justify-between py-2.5">
                          <span className="font-medium text-slate-800 dark:text-slate-200">{r.region}</span>
                          <span className="font-mono text-slate-500 tabular-nums dark:text-slate-400">
                            {r.load} · <span className={r.status === 'Nominal' ? 'text-emerald-500' : 'text-amber-500'}>{r.status}</span>
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-200 bg-white p-5 lg:col-span-4 dark:border-slate-800 dark:bg-[#0B1120]">
                    <div className="flex items-center justify-between">
                      <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                        Priority CVE Watchlist
                      </h2>
                      <button
                        type="button"
                        onClick={() => onNavigate('threats')}
                        className="text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                      >
                        Full Center
                      </button>
                    </div>
                    <div className="mt-3 divide-y divide-slate-100 text-xs dark:divide-slate-800">
                      {THREAT_ADVISORIES.slice(0, 4).map((cve) => (
                        <div key={cve.id} className="py-2.5">
                          <div className="flex items-center justify-between font-mono">
                            <span className="font-semibold text-cyan-600 dark:text-cyan-400">{cve.cveId}</span>
                            <span className={severityText(cve.severity)}>CVSS {cve.cvss.toFixed(1)}</span>
                          </div>
                          <p className="mt-0.5 truncate text-slate-600 dark:text-slate-300">{cve.title}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {wid === 'timeline' && (
                <div className="p-3">
                  <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]">
                    <div className="flex items-center justify-between">
                      <h2 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                        Correlated Security Event Timeline (UTC)
                      </h2>
                      <button
                        type="button"
                        onClick={() =>
                          onAskJarvis(
                            'Analyze this correlated security event timeline (phishing email -> MOTW archive download -> encoded PowerShell -> outbound TLS beacon to 198.51.100.42:8443 -> EDR containment) and provide a NIST 800-61 incident response checklist.',
                            'incident-response',
                          )
                        }
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                      >
                        <Sparkles className="h-3.5 w-3.5" />
                        Triage with Jarvis AI
                      </button>
                    </div>
                    <div className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
                      {FORENSIC_TIMELINE_SAMPLE.map((ev) => (
                        <div key={ev.timestamp} className="grid gap-2 py-3 sm:grid-cols-12">
                          <span className="font-mono text-slate-500 tabular-nums sm:col-span-3 dark:text-slate-400">
                            {ev.timestamp}
                          </span>
                          <span className="font-medium text-slate-900 sm:col-span-3 dark:text-white">
                            {ev.source} · <span className={severityText(ev.severity)}>{ev.severity}</span>
                          </span>
                          <span className="text-slate-600 sm:col-span-6 dark:text-slate-300">
                            {ev.detail}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* TAB 2: ALERT TRIAGE & INCIDENT CASE MANAGEMENT */}
      {tab === 'cases' && (
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          {/* Live Alert Queue */}
          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-5 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Live Alert Triage Queue
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Escalate high-fidelity detections directly into tracked incident cases.
            </p>
            <div className="mt-4 space-y-3">
              {LIVE_ALERTS.map((alert) => (
                <div
                  key={alert.id}
                  className="rounded-xl border border-slate-200 p-4 dark:border-slate-800"
                >
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className={severityText(alert.severity)}>
                      {alert.id} · {alert.severity}
                    </span>
                    <span className="text-slate-500 dark:text-slate-400">{alert.time}</span>
                  </div>
                  <p className="mt-1.5 text-sm font-medium text-slate-900 dark:text-white">
                    {alert.title}
                  </p>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    {alert.source} · {alert.tactic}
                  </p>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        createCase({
                          title: alert.title,
                          severity: alert.severity,
                          mitreTactic: alert.tactic,
                          iocSummary: alert.ioc,
                        })
                      }
                      className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
                    >
                      Escalate to Case
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onAskJarvis(
                          `Investigate SOC alert "${alert.title}" (Source: ${alert.source}, MITRE Tactic: ${alert.tactic}, IOC: ${alert.ioc}). Provide triage queries and containment steps.`,
                          'log-analysis',
                        )
                      }
                      className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                    >
                      Analyze with Jarvis
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Case Management Workspace */}
          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-7 dark:border-slate-800 dark:bg-[#0B1120]">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                  Security Case Management
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {isAuthenticated
                    ? 'Synced to PostgreSQL Cloud SQL with automatic audit trail.'
                    : 'Stored locally; sign in via Profile to persist cases in Cloud SQL.'}
                </p>
              </div>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                createCase({
                  title: newCaseTitle,
                  severity: newCaseSeverity,
                  mitreTactic: newCaseTactic,
                  iocSummary: newCaseIoc,
                });
                setNewCaseTitle('');
                setNewCaseIoc('');
              }}
              className="mt-4 grid gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 sm:grid-cols-12 dark:border-slate-800 dark:bg-[#05070D]"
            >
              <input
                type="text"
                required
                value={newCaseTitle}
                onChange={(e) => setNewCaseTitle(e.target.value)}
                placeholder="Incident case title..."
                className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 sm:col-span-6 dark:border-slate-700 dark:bg-[#0B1120] dark:text-white"
              />
              <select
                value={newCaseSeverity}
                onChange={(e) => setNewCaseSeverity(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-900 sm:col-span-3 dark:border-slate-700 dark:bg-[#0B1120] dark:text-white"
              >
                <option>Critical</option>
                <option>High</option>
                <option>Medium</option>
                <option>Low</option>
              </select>
              <select
                value={newCaseTactic}
                onChange={(e) => setNewCaseTactic(e.target.value)}
                className="rounded-lg border border-slate-200 bg-white px-2.5 py-2 text-xs text-slate-900 sm:col-span-3 dark:border-slate-700 dark:bg-[#0B1120] dark:text-white"
              >
                <option>Initial Access</option>
                <option>Execution</option>
                <option>Persistence</option>
                <option>Privilege Escalation</option>
                <option>Defense Evasion</option>
                <option>Credential Access</option>
                <option>Exfiltration</option>
              </select>
              <input
                type="text"
                value={newCaseIoc}
                onChange={(e) => setNewCaseIoc(e.target.value)}
                placeholder="Primary IOC (IP, domain, hash, host)..."
                className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 sm:col-span-9 dark:border-slate-700 dark:bg-[#0B1120] dark:text-white"
              />
              <button
                type="submit"
                disabled={creatingCase}
                className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-400 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300 sm:col-span-3"
              >
                <Plus className="h-3.5 w-3.5" />
                Open Case
              </button>
            </form>

            <div className="mt-5 divide-y divide-slate-200 dark:divide-slate-800">
              {cases.map((c) => (
                <div key={c.id} className="py-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-xs font-mono">
                      <span className="font-semibold text-cyan-600 dark:text-cyan-400">{c.caseCode}</span>
                      <span className="mx-1.5 text-slate-400">·</span>
                      <span className={severityText(c.severity)}>{c.severity}</span>
                      <span className="mx-1.5 text-slate-400">·</span>
                      <span className="text-slate-500 dark:text-slate-400">{c.mitreTactic}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <select
                        value={c.status}
                        onChange={(e) => updateCaseStatus(c.id, e.target.value)}
                        aria-label={`Status for ${c.caseCode}`}
                        className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-800 dark:border-slate-700 dark:bg-[#05070D] dark:text-slate-200"
                      >
                        <option>Open</option>
                        <option>Investigating</option>
                        <option>Contained</option>
                        <option>Resolved</option>
                      </select>
                      <button
                        type="button"
                        onClick={() => removeCase(c.id)}
                        aria-label="Delete case"
                        className="rounded p-1.5 text-slate-400 hover:bg-rose-500/10 hover:text-rose-500"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                  <p className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-white">
                    {c.title}
                  </p>
                  {c.iocSummary && (
                    <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
                      IOC: {c.iocSummary}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: THREAT HUNTING WORKSPACE & IOC INVESTIGATION */}
      {tab === 'hunting' && (
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          <div className="space-y-4 lg:col-span-7">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Proactive Threat Hunting Playbooks (KQL · Splunk SPL · Elastic EQL)
            </h2>
            {HUNTING_QUERIES.map((hq) => (
              <div
                key={hq.id}
                className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                      {hq.platform} · {hq.tactic}
                    </p>
                    <h3 className="mt-0.5 font-display text-base font-semibold text-slate-900 dark:text-white">
                      {hq.title}
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText(hq.id, hq.query)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:border-slate-700 dark:text-slate-300"
                  >
                    {copiedId === hq.id ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedId === hq.id ? 'Copied' : 'Copy Query'}
                  </button>
                </div>
                <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">{hq.hypothesis}</p>
                <pre className="mt-3 overflow-x-auto rounded-xl bg-slate-950 p-3.5 font-mono text-xs leading-relaxed text-cyan-200">
                  {hq.query}
                </pre>
              </div>
            ))}
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-5 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              IOC Investigation Workbench
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Search IPv4, domains, SHA-256 hashes, or MITRE technique IDs.
            </p>
            <div className="relative mt-4">
              <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-400" />
              <input
                type="text"
                value={iocQuery}
                onChange={(e) => setIocQuery(e.target.value)}
                placeholder="Filter by IP, domain, hash, or MITRE ID..."
                className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 pr-3 pl-9 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
              />
            </div>
            <div className="mt-4 space-y-3">
              {filteredIocs.map((ioc) => (
                <div
                  key={ioc.id}
                  className="rounded-xl border border-slate-200 p-4 dark:border-slate-800"
                >
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="text-cyan-600 dark:text-cyan-400">
                      {ioc.type} · {ioc.mitre}
                    </span>
                    <span className={severityText(ioc.severity)}>
                      {ioc.severity} · {ioc.confidence}% conf.
                    </span>
                  </div>
                  <p className="mt-1.5 break-all font-mono text-xs font-semibold text-slate-900 dark:text-white">
                    {ioc.indicator}
                  </p>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">{ioc.family}</p>
                  <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                    Action: {ioc.recommendation}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: SIGMA & YARA DETECTION RULE LIBRARY */}
      {tab === 'rules' && (
        <div className="mt-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex gap-1.5">
              {(['All', 'Sigma', 'YARA'] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => setRuleFormat(fmt)}
                  className={`rounded-lg px-3.5 py-2 text-xs font-medium ${
                    ruleFormat === fmt
                      ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                      : 'bg-slate-100 text-slate-600 dark:bg-[#0B1120] dark:text-slate-400'
                  }`}
                >
                  {fmt === 'All' ? `All Rules (${DETECTION_RULES.length})` : `${fmt} Rules`}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() =>
                onAskJarvis(
                  'Help me write a production-ready Sigma detection rule and a matching YARA rule for suspicious archive staging in Linux /tmp directories.',
                  'log-analysis',
                )
              }
              className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
            >
              <Sparkles className="h-3.5 w-3.5" />
              Draft Custom Rule with Jarvis AI
            </button>
          </div>

          <div className="mt-5 grid gap-5 lg:grid-cols-2">
            {filteredRules.map((rule) => (
              <div
                key={rule.id}
                className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]"
              >
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-semibold text-cyan-600 dark:text-cyan-400">{rule.format}</span>
                      {' · '}
                      <span className={severityText(rule.severity)}>{rule.severity}</span>
                      {' · '}
                      {rule.mitreId} ({rule.tactic})
                    </p>
                    <h3 className="mt-1 font-display text-base font-semibold text-slate-900 dark:text-white">
                      {rule.title}
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText(rule.id, rule.code)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs text-slate-600 hover:text-slate-900 dark:border-slate-700 dark:text-slate-300"
                  >
                    {copiedId === rule.id ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedId === rule.id ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <p className="mt-2 text-xs text-slate-600 dark:text-slate-400">{rule.description}</p>
                <pre className="mt-3 overflow-x-auto rounded-xl bg-slate-950 p-3.5 font-mono text-[11px] leading-relaxed text-emerald-300">
                  {rule.code}
                </pre>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 5: MITRE ATT&CK NAVIGATOR */}
      {tab === 'mitre' && (
        <div className="mt-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <p className="text-slate-600 dark:text-slate-400">
              Select any technique cell to inspect detection engineering coverage or ask Jarvis for hunting ideas.
            </p>
            <div className="flex items-center gap-4 font-mono">
              <span className="text-emerald-600 dark:text-emerald-400">■ Automated</span>
              <span className="text-amber-600 dark:text-amber-400">■ Monitored</span>
              <span className="text-slate-500 dark:text-slate-400">■ Planned</span>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
            {MITRE_NAVIGATOR_MATRIX.map((col) => (
              <div
                key={col.id}
                className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#0B1120]"
              >
                <p className="font-mono text-[11px] text-cyan-600 dark:text-cyan-400">{col.id}</p>
                <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                  {col.tactic}
                </h3>
                <div className="mt-3 space-y-2">
                  {col.techniques.map((tech) => (
                    <button
                      key={tech.id}
                      type="button"
                      onClick={() => setSelectedMitre({tactic: col.tactic, ...tech})}
                      className={`w-full rounded-xl border p-2.5 text-left transition-colors ${
                        selectedMitre?.id === tech.id
                          ? 'border-cyan-500 bg-cyan-500/10'
                          : 'border-slate-200 hover:border-cyan-500/50 dark:border-slate-800'
                      }`}
                    >
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <span className="font-semibold text-slate-800 dark:text-slate-200">{tech.id}</span>
                        <span
                          className={
                            tech.coverage === 'Automated'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : tech.coverage === 'Monitored'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-slate-500'
                          }
                        >
                          {tech.coverage}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">{tech.name}</p>
                      <p className="mt-1 font-mono text-[10px] text-slate-400 tabular-nums">
                        {tech.detections} active rules
                      </p>
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>

          {selectedMitre && (
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-cyan-500/40 bg-white p-5 dark:bg-[#0B1120]">
              <div>
                <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                  {selectedMitre.tactic} · {selectedMitre.id} · {selectedMitre.coverage} ({selectedMitre.detections} rules)
                </p>
                <h3 className="mt-1 font-display text-lg font-semibold text-slate-900 dark:text-white">
                  {selectedMitre.name}
                </h3>
              </div>
              <button
                type="button"
                onClick={() =>
                  onAskJarvis(
                    `Explain MITRE ATT&CK technique ${selectedMitre.id} (${selectedMitre.name}) under ${selectedMitre.tactic}, including primary telemetry sources, Sigma detection logic, and preventive controls.`,
                    'threat-intel',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300"
              >
                <AlertTriangle className="h-3.5 w-3.5" />
                Deep-Dive with Jarvis AI
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
};
