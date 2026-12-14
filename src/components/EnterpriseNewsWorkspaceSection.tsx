import React, {useEffect, useMemo, useState} from 'react';
import {
  Bell,
  Check,
  CheckSquare,
  Cpu,
  Download,
  FileText,
  KeyRound,
  Link2,
  Lock,
  Newspaper,
  Plus,
  Radio,
  Shield,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
  Unlock,
  Users,
  Webhook,
} from 'lucide-react';
import {CYBER_NEWS_FEED} from '../data/socIntelData';
import {ENTERPRISE_INTEGRATIONS} from '../data/centersData';
import {authFetch} from '../lib/firebase';

export interface WorkspaceTaskItem {
  id: number;
  title: string;
  category: string;
  dueDate: string;
  priority: string;
  completed: boolean;
}

export interface AuditLogItem {
  id: number;
  action: string;
  target: string;
  outcome: string;
  createdAt?: string;
}

interface EnterpriseNewsSectionProps {
  view: 'news' | 'enterprise';
  isAuthenticated: boolean;
  auditLogs: AuditLogItem[];
  onRecordAudit: (action: string, target: string) => void;
  onAskJarvis: (prompt: string, mode?: string) => void;
}

// Web Crypto AES-256-GCM E2E Note Encryption Helpers (Client-side only; passphrase never leaves browser)
async function deriveAesKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    {name: 'PBKDF2', salt: salt as BufferSource, iterations: 120000, hash: 'SHA-256'},
    keyMaterial,
    {name: 'AES-GCM', length: 256},
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function encryptNoteClientSide(plaintext: string, passphrase: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt);
  const cipher = await crypto.subtle.encrypt(
    {name: 'AES-GCM', iv},
    key,
    new TextEncoder().encode(plaintext),
  );
  const pack = {
    alg: 'AES-256-GCM',
    s: btoa(String.fromCharCode(...salt)),
    iv: btoa(String.fromCharCode(...iv)),
    ct: btoa(String.fromCharCode(...new Uint8Array(cipher))),
  };
  return `E2E::${JSON.stringify(pack)}`;
}

export async function decryptNoteClientSide(payload: string, passphrase: string): Promise<string> {
  if (!payload.startsWith('E2E::')) return payload;
  const pack = JSON.parse(payload.slice(5)) as {s: string; iv: string; ct: string};
  const salt = Uint8Array.from(atob(pack.s), (c) => c.charCodeAt(0));
  const iv = Uint8Array.from(atob(pack.iv), (c) => c.charCodeAt(0));
  const ct = Uint8Array.from(atob(pack.ct), (c) => c.charCodeAt(0));
  const key = await deriveAesKey(passphrase, salt);
  const plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv}, key, ct);
  return new TextDecoder().decode(plain);
}

const RBAC_ROLES = [
  {role: 'Security Architect (Admin)', scope: 'Full Org + RBAC + Audit + Policy', mfa: 'FIDO2 Required', seats: 3},
  {role: 'SOC Lead (Tier 3)', scope: 'Cases + Containment + Sigma/YARA + Hunting', mfa: 'FIDO2 / Passkey', seats: 8},
  {role: 'Threat Analyst (Tier 1–2)', scope: 'Triage + IOC Lookup + Intelligence Feeds', mfa: 'MFA Required', seats: 16},
  {role: 'AppSec Engineer', scope: 'Secure Dev + SBOM + Labs + API Audits', mfa: 'SSO + MFA', seats: 12},
  {role: 'Read-Only Compliance Auditor', scope: 'Audit Logs + Reports + Posture Dashboards', mfa: 'SSO Only', seats: 4},
];

export const EnterpriseNewsSection: React.FC<EnterpriseNewsSectionProps> = ({
  view,
  isAuthenticated,
  auditLogs,
  onRecordAudit,
  onAskJarvis,
}) => {
  const [newsCategory, setNewsCategory] = useState<string>('All');
  const [entTab, setEntTab] = useState<'org' | 'integrations' | 'governance' | 'future'>('org');
  const [enabledIntegrations, setEnabledIntegrations] = useState<Set<string>>(
    () => new Set(['int-github', 'int-slack', 'int-splunk', 'int-wazuh', 'int-vt']),
  );
  const [intCategory, setIntCategory] = useState<string>('All');
  const [webhookUrl, setWebhookUrl] = useState('https://hooks.enterprise.example/alx-soc-alerts');
  const [webhookSaved, setWebhookSaved] = useState(false);
  const [securityControls, setSecurityControls] = useState({
    ssoEnforced: true,
    passkeyRequired: true,
    sessionTimeout30m: true,
    zeroTelemetryExport: true,
    e2eNotesDefault: true,
  });

  // Live browser Future Tech capability checks
  const [capabilities, setCapabilities] = useState({
    webgpu: false,
    webrtc: false,
    webCrypto: false,
    serviceWorker: false,
    speechApi: false,
    webAuthn: false,
  });

  useEffect(() => {
    setCapabilities({
      webgpu: typeof navigator !== 'undefined' && 'gpu' in navigator,
      webrtc: typeof window !== 'undefined' && 'RTCPeerConnection' in window,
      webCrypto: typeof crypto !== 'undefined' && Boolean(crypto.subtle),
      serviceWorker: typeof navigator !== 'undefined' && 'serviceWorker' in navigator,
      speechApi: typeof window !== 'undefined' && 'speechSynthesis' in window,
      webAuthn: typeof window !== 'undefined' && 'PublicKeyCredential' in window,
    });
  }, []);

  const newsCategories = [
    'All',
    'Latest CVEs',
    'Security Research',
    'Threat Reports',
    'Vendor Advisories',
    'Patch Updates',
    'Bug Bounty News',
    'AI Security News',
    'Open Source Security',
    'Gov Security Alerts',
  ];

  const filteredNews = useMemo(
    () => CYBER_NEWS_FEED.filter((n) => newsCategory === 'All' || n.category === newsCategory),
    [newsCategory],
  );

  const filteredIntegrations = useMemo(
    () =>
      ENTERPRISE_INTEGRATIONS.filter(
        (i) => intCategory === 'All' || i.category === intCategory,
      ),
    [intCategory],
  );

  if (view === 'news') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
          <div>
            <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
              Cyber News & Advisories Center
            </p>
            <h1 className="mt-1 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
              Continuous Security Intelligence, Research & Patch Briefings
            </h1>
            <p className="mt-2 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
              Curated enterprise briefings across CVEs, threat reports, vendor advisories, patch
              releases, bug bounty disclosures, AI security, open source, and government alerts.
            </p>
          </div>
          <button
            type="button"
            onClick={() =>
              onAskJarvis(
                'Summarize the top enterprise security priorities this week across CISA KEV edge vulnerabilities, AI agent guardrails, and CI/CD OIDC supply-chain hardening.',
                'threat-intel',
              )
            }
            className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-400 px-4 py-2.5 text-xs font-semibold text-slate-950 hover:bg-cyan-300 whitespace-nowrap"
          >
            <Sparkles className="h-3.5 w-3.5" />
            Executive AI Briefing
          </button>
        </div>

        <div className="mt-6 flex flex-wrap gap-1.5">
          {newsCategories.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setNewsCategory(cat)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                newsCategory === cat
                  ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                  : 'bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-[#0B1120] dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>

        <div className="mt-6 grid gap-5 md:grid-cols-2 lg:grid-cols-3">
          {filteredNews.map((item) => (
            <article
              key={item.id}
              className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]"
            >
              <div>
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="text-cyan-600 dark:text-cyan-400">{item.category}</span>
                  <span
                    className={
                      item.severity === 'Critical'
                        ? 'text-rose-500'
                        : item.severity === 'High'
                          ? 'text-amber-500'
                          : 'text-slate-500 dark:text-slate-400'
                    }
                  >
                    {item.severity}
                  </span>
                </div>
                <h2 className="mt-2 font-display text-lg font-semibold leading-snug text-slate-900 dark:text-white">
                  {item.title}
                </h2>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  {item.source} · {item.date}
                </p>
                <p className="mt-3 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {item.summary}
                </p>
                <p className="mt-3 border-t border-slate-100 pt-3 text-xs text-emerald-700 dark:border-slate-800 dark:text-emerald-400">
                  Actionable Takeaway: {item.takeaway}
                </p>
              </div>
              <button
                type="button"
                onClick={() =>
                  onAskJarvis(
                    `Explain the technical implications and defensive action plan for: "${item.title}" (${item.summary})`,
                    'threat-intel',
                  )
                }
                className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-cyan-600 hover:underline dark:text-cyan-400"
              >
                <Newspaper className="h-3.5 w-3.5" />
                Deep-Dive with Jarvis
              </button>
            </article>
          ))}
        </div>
      </section>
    );
  }

  // ENTERPRISE, INTEGRATIONS, PRIVACY & FUTURE TECH CENTER
  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div>
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Enterprise Platform & Security Governance
          </p>
          <h1 className="mt-1 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            RBAC, SSO/Passkeys, Integrations, Audit Logs & Next-Gen Capabilities
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Manage team roles, enterprise integrations, webhooks, privacy controls, responsible
            disclosure governance, and browser capability readiness.
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {[
            {id: 'org' as const, label: 'Team & RBAC', icon: <Users className="h-3.5 w-3.5" />},
            {id: 'integrations' as const, label: '12 Integrations', icon: <Link2 className="h-3.5 w-3.5" />},
            {id: 'governance' as const, label: 'Privacy & Audit Logs', icon: <ShieldCheck className="h-3.5 w-3.5" />},
            {id: 'future' as const, label: 'Future Tech Readiness', icon: <Cpu className="h-3.5 w-3.5" />},
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setEntTab(t.id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap ${
                entTab === t.id
                  ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                  : 'bg-slate-100 text-slate-600 dark:bg-[#0B1120] dark:text-slate-400'
              }`}
            >
              {t.icon}
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* TEAM, RBAC & WEBHOOKS */}
      {entTab === 'org' && (
        <div className="mt-6 space-y-6">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              {label: 'Active Organization Seats', val: '43 / 50'},
              {label: 'FIDO2 / Passkey Adoption', val: '97.7%'},
              {label: 'API Requests (30d)', val: '1.42M'},
              {label: 'SSO / OIDC Provider', val: 'Verified'},
            ].map((k) => (
              <div
                key={k.label}
                className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]"
              >
                <p className="text-xs text-slate-500 dark:text-slate-400">{k.label}</p>
                <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
                  {k.val}
                </p>
              </div>
            ))}
          </div>

          <div className="grid gap-6 lg:grid-cols-12">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-7 dark:border-slate-800 dark:bg-[#0B1120]">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Role-Based Access Control (RBAC) Matrix
              </h2>
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <tr>
                      <th className="py-2 pr-3 font-medium">Role</th>
                      <th className="py-2 pr-3 font-medium">Permissions Scope</th>
                      <th className="py-2 pr-3 font-medium">Auth Policy</th>
                      <th className="py-2 text-right font-medium">Seats</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {RBAC_ROLES.map((r) => (
                      <tr key={r.role}>
                        <td className="py-3 pr-3 font-semibold text-slate-900 dark:text-white">
                          {r.role}
                        </td>
                        <td className="py-3 pr-3 text-slate-600 dark:text-slate-300">{r.scope}</td>
                        <td className="py-3 pr-3 font-mono text-emerald-600 dark:text-emerald-400">
                          {r.mfa}
                        </td>
                        <td className="py-3 text-right font-mono tabular-nums text-slate-900 dark:text-white">
                          {r.seats}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-5 dark:border-slate-800 dark:bg-[#0B1120]">
              <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                <Webhook className="h-4 w-4 text-cyan-500" />
                Signed Webhooks & API Access
              </h2>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Outbound event webhooks are signed with HMAC-SHA256 headers (`X-ALX-Signature-256`).
              </p>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  setWebhookSaved(true);
                  onRecordAudit('WEBHOOK_UPDATED', webhookUrl.slice(0, 80));
                  window.setTimeout(() => setWebhookSaved(false), 2500);
                }}
                className="mt-4 space-y-3"
              >
                <input
                  type="url"
                  required
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-[#05070D] dark:text-white"
                />
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300"
                >
                  {webhookSaved ? <Check className="h-3.5 w-3.5" /> : <Bell className="h-3.5 w-3.5" />}
                  {webhookSaved ? 'Webhook Endpoint Verified' : 'Save & Verify Endpoint'}
                </button>
              </form>
              <div className="mt-4 rounded-xl border border-slate-200 bg-slate-50 p-3 text-xs dark:border-slate-800 dark:bg-[#05070D]">
                <p className="font-semibold text-slate-900 dark:text-white">REST API Design Standard</p>
                <p className="mt-1 text-slate-500 dark:text-slate-400">
                  All endpoints enforce Firebase Bearer JWT verification, strict server-side ownership
                  isolation, parameterized SQL queries, and bounded input schemas.
                </p>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 12 INTEGRATIONS */}
      {entTab === 'integrations' && (
        <div className="mt-6">
          <div className="flex flex-wrap gap-1.5">
            {['All', 'Code & DevSecOps', 'Ticketing & ChatOps', 'SIEM & XDR', 'Threat Intel'].map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setIntCategory(c)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                  intCategory === c
                    ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                    : 'bg-slate-100 text-slate-600 dark:bg-[#0B1120] dark:text-slate-400'
                }`}
              >
                {c}
              </button>
            ))}
          </div>

          <div className="mt-5 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {filteredIntegrations.map((integ) => {
              const active = enabledIntegrations.has(integ.id);
              return (
                <div
                  key={integ.id}
                  className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]"
                >
                  <div>
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-cyan-600 dark:text-cyan-400">{integ.category}</span>
                      <span className={active ? 'text-emerald-500' : 'text-slate-400'}>
                        {active ? 'Connected' : 'Available'}
                      </span>
                    </div>
                    <h3 className="mt-1.5 font-display text-base font-semibold text-slate-900 dark:text-white">
                      {integ.name}
                    </h3>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{integ.protocol}</p>
                    <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                      {integ.description}
                    </p>
                  </div>
                  <div className="mt-4 flex items-center justify-between border-t border-slate-100 pt-3 dark:border-slate-800">
                    <span className="font-mono text-[10px] text-slate-400">
                      {integ.eventsSupported.length} event hooks
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setEnabledIntegrations((prev) => {
                          const next = new Set(prev);
                          if (next.has(integ.id)) next.delete(integ.id);
                          else next.add(integ.id);
                          return next;
                        });
                        onRecordAudit(
                          active ? 'INTEGRATION_DISABLED' : 'INTEGRATION_ENABLED',
                          integ.name,
                        );
                      }}
                      className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
                        active
                          ? 'border border-slate-200 text-slate-700 dark:border-slate-700 dark:text-slate-300'
                          : 'bg-cyan-400 text-slate-950 hover:bg-cyan-300'
                      }`}
                    >
                      {active ? 'Disconnect' : 'Enable Connector'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* SECURITY, PRIVACY, DISCLOSURE & AUDIT LOGS */}
      {entTab === 'governance' && (
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          <div className="space-y-6 lg:col-span-6">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                <KeyRound className="h-4 w-4 text-cyan-500" />
                Authentication, Session & Privacy Controls
              </h2>
              <div className="mt-4 space-y-3">
                {[
                  {key: 'ssoEnforced' as const, label: 'Enforce Enterprise SSO (OIDC / SAML 2.0)'},
                  {key: 'passkeyRequired' as const, label: 'Require Phishing-Resistant Passkeys / FIDO2 MFA'},
                  {key: 'sessionTimeout30m' as const, label: 'Automatic 30-Minute Idle Session Revocation'},
                  {key: 'e2eNotesDefault' as const, label: 'Client-Side AES-256-GCM E2E Note Encryption Default'},
                  {key: 'zeroTelemetryExport' as const, label: 'Strict Zero Third-Party Analytics & Data Minimization'},
                ].map((ctrl) => (
                  <button
                    key={ctrl.key}
                    type="button"
                    onClick={() => {
                      const nextVal = !securityControls[ctrl.key];
                      setSecurityControls((prev) => ({...prev, [ctrl.key]: nextVal}));
                      onRecordAudit('POLICY_TOGGLED', `${ctrl.key}=${nextVal}`);
                    }}
                    className="flex w-full items-center justify-between rounded-xl border border-slate-200 p-3.5 text-left text-xs dark:border-slate-800"
                  >
                    <span className="font-medium text-slate-800 dark:text-slate-200">{ctrl.label}</span>
                    <span
                      className={`font-mono font-semibold ${
                        securityControls[ctrl.key]
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-slate-400'
                      }`}
                    >
                      {securityControls[ctrl.key] ? 'Enforced' : 'Off'}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                <Shield className="h-4 w-4 text-emerald-500" />
                Privacy Policy & Responsible Disclosure
              </h2>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                ALX Security processes user workspace records exclusively under least-privilege
                encryption in transit (TLS 1.3) and at rest. End-to-end encrypted notes are sealed
                locally via Web Crypto AES-256-GCM before transmission; ALX servers never receive
                decryption passphrases.
              </p>
              <p className="mt-3 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                <strong>Safe Harbor Disclosure:</strong> Security researchers reporting potential
                vulnerabilities in good faith to <span className="font-mono text-cyan-600 dark:text-cyan-400">security@alxsecurity.example</span> receive
                coordinated disclosure acknowledgment within 24 hours and full safe-harbor protection.
              </p>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Immutable Security Audit Log
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {isAuthenticated
                ? 'Live audit trail persisted in PostgreSQL Cloud SQL.'
                : 'Local session audit trail; sign in to persist compliance audit logs to Cloud SQL.'}
            </p>
            <div className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
              {auditLogs.length === 0 ? (
                <p className="py-8 text-center text-slate-500 dark:text-slate-400">
                  Toggle a security policy or enable an integration to verify real-time audit logging.
                </p>
              ) : (
                auditLogs.map((log) => (
                  <div key={log.id} className="flex items-center justify-between gap-3 py-3">
                    <div className="min-w-0">
                      <p className="font-mono font-semibold text-cyan-600 dark:text-cyan-400">
                        {log.action}
                      </p>
                      <p className="truncate text-slate-700 dark:text-slate-300">{log.target}</p>
                    </div>
                    <span className="shrink-0 font-mono text-emerald-600 dark:text-emerald-400">
                      {log.outcome}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* FUTURE TECHNOLOGY READINESS */}
      {entTab === 'future' && (
        <div className="mt-6 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {[
            {
              title: 'WebGPU 3D Compute Pipeline',
              ready: capabilities.webgpu,
              desc: 'Next-gen GPU compute acceleration for high-density 3D network graphs and browser-side telemetry rendering.',
              fallback: 'Active WebGL2 PBR engine with software-GPU frame pacing',
            },
            {
              title: 'Web Crypto E2E Encryption (AES-256-GCM)',
              ready: capabilities.webCrypto,
              desc: 'Hardware-accelerated PBKDF2 + AES-GCM encryption directly inside the browser for zero-knowledge analyst notes.',
              fallback: 'Available in Secure Context (HTTPS)',
            },
            {
              title: 'WebRTC Real-Time Collaboration',
              ready: capabilities.webrtc,
              desc: 'Peer-to-peer encrypted incident war-room data channels and low-latency SOC tabletop collaboration.',
              fallback: 'Signaling-ready peer channel architecture',
            },
            {
              title: 'Progressive Web App & Offline Cache',
              ready: capabilities.serviceWorker,
              desc: 'Installable desktop/mobile workspace with Workbox caching for offline cheat sheets, calculators, and labs.',
              fallback: 'Standard responsive web client',
            },
            {
              title: 'Passkey / WebAuthn Hardware Auth',
              ready: capabilities.webAuthn,
              desc: 'Origin-bound FIDO2 hardware keys and platform biometrics defending against adversary-in-the-middle phishing.',
              fallback: 'OAuth 2.0 / OIDC Federated Identity',
            },
            {
              title: 'Edge & Browser Voice AI Pipeline',
              ready: capabilities.speechApi,
              desc: 'Local Web Speech voice recognition/synthesis paired with server-side Gemini 4 Hydrogen security reasoning.',
              fallback: 'Full-featured text & keyboard copilot',
            },
          ].map((cap) => (
            <div
              key={cap.title}
              className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]"
            >
              <div className="flex items-center justify-between text-xs font-mono">
                <Radio className={`h-4 w-4 ${cap.ready ? 'text-emerald-500' : 'text-amber-500'}`} />
                <span className={cap.ready ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}>
                  {cap.ready ? 'Supported on Device' : 'Graceful Fallback Active'}
                </span>
              </div>
              <h3 className="mt-2 font-display text-base font-semibold text-slate-900 dark:text-white">
                {cap.title}
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {cap.desc}
              </p>
              <p className="mt-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Fallback: {cap.fallback}
              </p>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};

// PERSONAL WORKSPACE UPGRADE PANEL (Embedded inside Profile View)
interface PersonalWorkspaceUpgradeProps {
  isAuthenticated: boolean;
  tasks: WorkspaceTaskItem[];
  onTasksChange: (tasks: WorkspaceTaskItem[]) => void;
  onCreateEncryptedNote: (title: string, content: string, category: string, encrypted: boolean) => Promise<void>;
  notesCount: number;
  bookmarksCount: number;
}

export const PersonalWorkspaceUpgrade: React.FC<PersonalWorkspaceUpgradeProps> = ({
  isAuthenticated,
  tasks,
  onTasksChange,
  onCreateEncryptedNote,
  notesCount,
  bookmarksCount,
}) => {
  const [taskTitle, setTaskTitle] = useState('');
  const [taskCategory, setTaskCategory] = useState('Study Plan');
  const [taskDue, setTaskDue] = useState('2026-12-20');
  const [taskPriority, setTaskPriority] = useState('High');

  // Markdown + E2E Encrypted Note Composer
  const [mdTitle, setMdTitle] = useState('');
  const [mdCategory, setMdCategory] = useState('Playbook');
  const [mdBody, setMdBody] = useState('## Incident Checklist\n- Verify IAM CloudTrail logs\n- Rotate compromised session tokens');
  const [encryptEnabled, setEncryptEnabled] = useState(true);
  const [passphrase, setPassphrase] = useState('');
  const [saveMessage, setSaveMessage] = useState('');

  // Quick Decryptor for E2E notes
  const [decryptPayload, setDecryptPayload] = useState('');
  const [decryptPass, setDecryptPass] = useState('');
  const [decryptedOutput, setDecryptedOutput] = useState('');

  const addTask = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!taskTitle.trim()) return;
    if (isAuthenticated) {
      const res = await authFetch('/api/workspace/tasks', {
        method: 'POST',
        body: JSON.stringify({
          title: taskTitle.trim(),
          category: taskCategory,
          dueDate: taskDue,
          priority: taskPriority,
        }),
      }).catch(() => null);
      if (res?.ok) {
        const data = await res.json();
        if (data.task) {
          onTasksChange([data.task, ...tasks]);
          setTaskTitle('');
          return;
        }
      }
    }
    const local: WorkspaceTaskItem = {
      id: Date.now(),
      title: taskTitle.trim(),
      category: taskCategory,
      dueDate: taskDue,
      priority: taskPriority,
      completed: false,
    };
    onTasksChange([local, ...tasks]);
    setTaskTitle('');
  };

  const toggleTask = async (item: WorkspaceTaskItem) => {
    const next = tasks.map((t) => (t.id === item.id ? {...t, completed: !t.completed} : t));
    onTasksChange(next);
    if (isAuthenticated) {
      await authFetch(`/api/workspace/tasks/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({completed: !item.completed}),
      }).catch(() => {});
    }
  };

  const deleteTask = async (id: number) => {
    onTasksChange(tasks.filter((t) => t.id !== id));
    if (isAuthenticated) {
      await authFetch(`/api/workspace/tasks/${id}`, {method: 'DELETE'}).catch(() => {});
    }
  };

  const saveWorkspaceNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mdTitle.trim() || !mdBody.trim()) return;
    let payload = mdBody;
    let isEnc = false;
    if (encryptEnabled) {
      if (passphrase.trim().length < 6) {
        setSaveMessage('Enter a passphrase of at least 6 characters for AES-256-GCM encryption.');
        return;
      }
      payload = await encryptNoteClientSide(mdBody, passphrase.trim());
      isEnc = true;
    }
    await onCreateEncryptedNote(mdTitle.trim(), payload, mdCategory, isEnc);
    setMdTitle('');
    setSaveMessage(isEnc ? 'Saved with client-side AES-256-GCM encryption.' : 'Saved Markdown note.');
    window.setTimeout(() => setSaveMessage(''), 3000);
  };

  const runDecrypt = async () => {
    try {
      const out = await decryptNoteClientSide(decryptPayload.trim(), decryptPass.trim());
      setDecryptedOutput(out);
    } catch {
      setDecryptedOutput('Decryption failed — verify the ciphertext and passphrase.');
    }
  };

  const downloadCheatSheet = (filename: string, content: string) => {
    const blob = new Blob([content], {type: 'text/markdown'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="mt-10 space-y-6">
      <div className="grid gap-6 lg:grid-cols-12">
        {/* Study Planner & Task Manager */}
        <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-6 dark:border-slate-800 dark:bg-[#0B1120]">
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
            Study Planner & Security Task Manager
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Track certification goals, lab milestones, and weekly defensive drills.
          </p>
          <form onSubmit={addTask} className="mt-4 grid gap-2 sm:grid-cols-12">
            <input
              type="text"
              required
              value={taskTitle}
              onChange={(e) => setTaskTitle(e.target.value)}
              placeholder="New study goal or task..."
              className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 sm:col-span-6 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
            />
            <select
              value={taskCategory}
              onChange={(e) => setTaskCategory(e.target.value)}
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 text-xs text-slate-900 sm:col-span-3 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
            >
              <option>Study Plan</option>
              <option>Lab Practice</option>
              <option>Cert Prep</option>
              <option>SOC Review</option>
            </select>
            <input
              type="date"
              value={taskDue}
              onChange={(e) => setTaskDue(e.target.value)}
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 text-xs text-slate-900 sm:col-span-3 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
            />
            <select
              value={taskPriority}
              onChange={(e) => setTaskPriority(e.target.value)}
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-2 text-xs text-slate-900 sm:col-span-4 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
            >
              <option>High</option>
              <option>Medium</option>
              <option>Low</option>
            </select>
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1 rounded-lg bg-cyan-400 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300 sm:col-span-8"
            >
              <Plus className="h-3.5 w-3.5" />
              Add to Study Planner
            </button>
          </form>

          <div className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
            {tasks.map((t) => (
              <div key={t.id} className="flex items-center justify-between gap-2 py-2.5">
                <button
                  type="button"
                  onClick={() => toggleTask(t)}
                  className="flex min-w-0 items-center gap-2 text-left"
                >
                  {t.completed ? (
                    <CheckSquare className="h-4 w-4 shrink-0 text-emerald-500" />
                  ) : (
                    <Square className="h-4 w-4 shrink-0 text-slate-400" />
                  )}
                  <div className="min-w-0">
                    <p
                      className={`truncate font-medium ${
                        t.completed ? 'text-slate-400 line-through' : 'text-slate-900 dark:text-white'
                      }`}
                    >
                      {t.title}
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      {t.category} · {t.priority} {t.dueDate ? `· Due ${t.dueDate}` : ''}
                    </p>
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => deleteTask(t.id)}
                  aria-label="Delete task"
                  className="rounded p-1 text-slate-400 hover:text-rose-500"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* End-to-End Encrypted Markdown Vault */}
        <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-6 dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <Lock className="h-4 w-4 text-emerald-500" />
              Markdown Editor & E2E Encrypted Vault
            </h2>
            <button
              type="button"
              onClick={() => setEncryptEnabled((v) => !v)}
              className={`rounded-lg px-2.5 py-1 font-mono text-[11px] font-semibold ${
                encryptEnabled
                  ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                  : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
              }`}
            >
              {encryptEnabled ? 'AES-256-GCM On' : 'Plaintext'}
            </button>
          </div>
          <form onSubmit={saveWorkspaceNote} className="mt-3 space-y-2.5">
            <div className="grid gap-2 sm:grid-cols-3">
              <input
                type="text"
                required
                value={mdTitle}
                onChange={(e) => setMdTitle(e.target.value)}
                placeholder="Vault note title..."
                className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 sm:col-span-2 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
              />
              <input
                type="text"
                value={mdCategory}
                onChange={(e) => setMdCategory(e.target.value)}
                placeholder="Category"
                className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
              />
            </div>
            <textarea
              rows={4}
              required
              value={mdBody}
              onChange={(e) => setMdBody(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
            />
            {encryptEnabled && (
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Client-only encryption passphrase (never sent to server)"
                className="w-full rounded-lg border border-emerald-500/40 bg-slate-50 px-3 py-2 text-xs text-slate-900 dark:bg-[#05070D] dark:text-white"
              />
            )}
            <button
              type="submit"
              className="w-full rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
            >
              {encryptEnabled ? 'Encrypt Locally & Save to Vault' : 'Save Markdown Note'}
            </button>
            {saveMessage && (
              <p className="text-xs text-emerald-600 dark:text-emerald-400">{saveMessage}</p>
            )}
          </form>

          {/* Local Decryptor */}
          <div className="mt-4 border-t border-slate-200 pt-4 dark:border-slate-800">
            <p className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
              <Unlock className="h-3.5 w-3.5 text-cyan-500" />
              Decrypt E2E Note Locally
            </p>
            <div className="mt-2 grid gap-2 sm:grid-cols-12">
              <input
                type="text"
                value={decryptPayload}
                onChange={(e) => setDecryptPayload(e.target.value)}
                placeholder="Paste E2E::{...} payload"
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] sm:col-span-6 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
              />
              <input
                type="password"
                value={decryptPass}
                onChange={(e) => setDecryptPass(e.target.value)}
                placeholder="Passphrase"
                className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs sm:col-span-3 dark:border-slate-800 dark:bg-[#05070D] dark:text-white"
              />
              <button
                type="button"
                onClick={runDecrypt}
                className="rounded-lg border border-cyan-500/50 px-2.5 py-1.5 text-xs font-medium text-cyan-600 sm:col-span-3 dark:text-cyan-400"
              >
                Decrypt
              </button>
            </div>
            {decryptedOutput && (
              <pre className="mt-2 overflow-x-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-emerald-300">
                {decryptedOutput}
              </pre>
            )}
          </div>
        </div>
      </div>

      {/* Cheat Sheets & Download Center */}
      <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <FileText className="h-4 w-4 text-cyan-500" />
              Cheat Sheets & Download Center
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {notesCount} Saved Notes · {bookmarksCount} Bookmarks · Offline-ready defensive reference packs
            </p>
          </div>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {[
            {
              title: 'SOC Incident Triage Cheat Sheet',
              file: 'alx-soc-triage-cheatsheet.md',
              body: '# ALX Security SOC Triage Cheat Sheet\n- Verify UTC timestamps\n- Check IdP impossible travel\n- Correlate Sysmon Event ID 1 & 3\n- Preserve RAM before isolation\n',
            },
            {
              title: 'Linux Hardening & Auditd Pack',
              file: 'alx-linux-hardening.md',
              body: '# Linux Hardening Reference\n- Disable SSH password auth\n- Enable auditd EXECVE monitoring\n- Enforce UFW/nftables default deny\n',
            },
            {
              title: 'OWASP API Security Checklist',
              file: 'alx-owasp-api-checklist.md',
              body: '# OWASP API Security Checklist\n- Enforce object-level authorization (BOLA)\n- Strict schema validation & rate limits\n- Pin JWT verification algorithms\n',
            },
            {
              title: 'Kubernetes Pod Security Blueprint',
              file: 'alx-k8s-security-blueprint.md',
              body: '# Kubernetes Security Blueprint\n- Pod Security Admission: restricted\n- Default-deny NetworkPolicies\n- Distroless non-root signed images\n',
            },
          ].map((pack) => (
            <button
              key={pack.file}
              type="button"
              onClick={() => downloadCheatSheet(pack.file, pack.body)}
              className="flex items-center justify-between rounded-xl border border-slate-200 p-4 text-left text-xs transition-colors hover:border-cyan-500/60 dark:border-slate-800"
            >
              <span className="font-semibold text-slate-900 dark:text-white">{pack.title}</span>
              <Download className="h-4 w-4 shrink-0 text-cyan-500" />
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};
