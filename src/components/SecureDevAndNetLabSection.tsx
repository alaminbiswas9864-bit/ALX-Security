import React, {useMemo, useState} from 'react';
import {
  ArrowRight,
  Check,
  CheckSquare,
  Code2,
  Copy,
  Download,
  Globe,
  Layers,
  Lock,
  Network,
  Package,
  Shield,
  Sparkles,
  Square,
} from 'lucide-react';
import {OSI_LAYERS, SECURE_LANG_GUIDES} from '../data/centersData';

interface SecureDevAndNetLabSectionProps {
  view: 'securedev' | 'netlab';
  onAskJarvis: (prompt: string, mode?: string) => void;
}

const TESTING_CHECKLIST = [
  'Enforce parameterized queries and strict runtime input validation on all API boundaries',
  'Verify server-side authorization and object-level ownership checks on every route',
  'Scan source code with SAST (Semgrep / CodeQL) and block critical findings in CI',
  'Run automated DAST against staging environments prior to production promotion',
  'Generate signed CycloneDX SBOM and verify SCA dependency vulnerability thresholds',
  'Validate strict CSP, HSTS, Secure/HttpOnly cookies, and SSRF egress allowlists',
];

const TLS_STEPS = [
  {
    step: 1,
    actor: 'Client -> Server',
    title: 'ClientHello + X25519 KeyShare',
    detail: 'Client proposes TLS 1.3 cipher suites (TLS_AES_256_GCM_SHA384), SNI hostname, ALPN (h2), and an ephemeral Elliptic Curve Diffie-Hellman key share in 1-RTT.',
  },
  {
    step: 2,
    actor: 'Server -> Client',
    title: 'ServerHello + KeyShare + Encrypted Extensions + Certificate + Finished',
    detail: 'Server picks cipher suite, sends its ephemeral KeyShare, derives handshake traffic keys immediately, and sends its X.509 certificate chain and CertificateVerify signature encrypted.',
  },
  {
    step: 3,
    actor: 'Client -> Server',
    title: 'Certificate Chain Verification + Client Finished',
    detail: 'Client validates certificate chain against trusted Root CAs, verifies hostname SAN and signature, derives application traffic secrets, and sends Finished MAC.',
  },
  {
    step: 4,
    actor: 'Bidirectional',
    title: 'AEAD Encrypted Application Data (Forward Secret)',
    detail: 'All HTTP/2 or HTTP/3 payloads flow encrypted with AES-256-GCM or ChaCha20-Poly1305. Compromising the server private key later cannot decrypt past sessions.',
  },
];

const DNS_STEPS = [
  {hop: '1. Stub Resolver', query: 'api.alxsecurity.example (A)', detail: 'OS checks local cache and /etc/hosts before forwarding to configured recursive resolver.'},
  {hop: '2. Recursive Resolver (DoH/DoT)', query: 'Query Root (.) NS', detail: 'Resolver validates DNSSEC chain starting from Root Trust Anchor and follows .example referral.'},
  {hop: '3. Authoritative Nameserver', query: 'Signed A + RRSIG Record', detail: 'Returns authoritative IPv4/IPv6 records with TTL=300 and cryptographic RRSIG signature.'},
  {hop: '4. Client Connection', query: 'Verified IP Returned', detail: 'Stub caches response for TTL seconds; application initiates TLS 1.3 handshake to verified endpoint.'},
];

export const SecureDevAndNetLabSection: React.FC<SecureDevAndNetLabSectionProps> = ({
  view,
  onAskJarvis,
}) => {
  // Secure Development state
  const [selectedLangId, setSelectedLangId] = useState(SECURE_LANG_GUIDES[0].id);
  const [reviewSnippet, setReviewSnippet] = useState('');
  const [pkgInput, setPkgInput] = useState(
    'express@4.21.2\nreact@19.0.1\ndrizzle-orm@0.45.1\nlodash@4.17.20\njsonwebtoken@8.5.1',
  );
  const [checkedItems, setCheckedItems] = useState<Set<number>>(() => new Set([0, 1]));
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Network Security Lab state
  const [netTab, setNetTab] = useState<'osi' | 'tls' | 'firewall' | 'arch'>('osi');
  const [selectedLayer, setSelectedLayer] = useState(7);
  const [tlsStep, setTlsStep] = useState(1);
  const [packetStage, setPacketStage] = useState(0);

  // Firewall Simulator state
  const [fwRules, setFwRules] = useState([
    {id: 1, action: 'ALLOW' as 'ALLOW' | 'DENY', proto: 'TCP', port: 443, source: '0.0.0.0/0', desc: 'Public HTTPS Ingress'},
    {id: 2, action: 'ALLOW' as 'ALLOW' | 'DENY', proto: 'TCP', port: 22, source: '10.0.0.0/8', desc: 'Internal Bastion SSH Only'},
    {id: 3, action: 'DENY' as 'ALLOW' | 'DENY', proto: 'TCP', port: 22, source: '0.0.0.0/0', desc: 'Block Public SSH'},
    {id: 4, action: 'DENY' as 'ALLOW' | 'DENY', proto: 'TCP', port: 5432, source: '0.0.0.0/0', desc: 'Block Direct Public PostgreSQL'},
  ]);
  const [testProto, setTestProto] = useState('TCP');
  const [testPort, setTestPort] = useState(22);
  const [testSource, setTestSource] = useState('203.0.113.15');

  // Network Architecture Builder state
  const [archBlocks, setArchBlocks] = useState<Record<string, boolean>>({
    waf: true,
    iap: true,
    mtls: true,
    ids: true,
    vpn: false,
    dbSeg: true,
  });

  const activeLang =
    SECURE_LANG_GUIDES.find((l) => l.id === selectedLangId) ?? SECURE_LANG_GUIDES[0];

  const dependencyScan = useMemo(() => {
    const lines = pkgInput
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    const knownFlags: Record<string, {sev: string; advice: string}> = {
      'lodash@4.17.20': {sev: 'High', advice: 'Prototype pollution fixed in >= 4.17.21'},
      'jsonwebtoken@8.5.1': {sev: 'High', advice: 'Upgrade to >= 9.0.0 to enforce strict key validation'},
      'minimist@1.2.5': {sev: 'Critical', advice: 'Prototype pollution fixed in >= 1.2.6'},
    };
    const components = lines.map((line) => {
      const [name, version = 'latest'] = line.split('@');
      const flag = knownFlags[line.toLowerCase()];
      return {
        name,
        version,
        purl: `pkg:npm/${name}@${version}`,
        status: flag ? flag.sev : 'Clean',
        advice: flag ? flag.advice : 'No known critical advisories in baseline index',
      };
    });
    const sbom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: `urn:uuid:${crypto.randomUUID()}`,
      version: 1,
      metadata: {timestamp: new Date().toISOString(), component: {name: 'alx-workspace-app', type: 'application'}},
      components: components.map((c) => ({
        type: 'library',
        name: c.name,
        version: c.version,
        purl: c.purl,
      })),
    };
    return {components, sbomJson: JSON.stringify(sbom, null, 2)};
  }, [pkgInput]);

  const fwEvaluation = useMemo(() => {
    const isInternal = testSource.startsWith('10.') || testSource.startsWith('192.168.');
    for (const rule of fwRules) {
      const protoMatch = rule.proto === testProto;
      const portMatch = rule.port === testPort;
      const srcMatch =
        rule.source === '0.0.0.0/0' || (rule.source === '10.0.0.0/8' && isInternal);
      if (protoMatch && portMatch && srcMatch) {
        return {matchedRule: rule, verdict: rule.action};
      }
    }
    return {
      matchedRule: null,
      verdict: 'DENY (Implicit Default Drop)',
    };
  }, [fwRules, testProto, testPort, testSource]);

  const copyText = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    window.setTimeout(() => setCopiedId(null), 1500);
  };

  const downloadSbom = () => {
    const blob = new Blob([dependencyScan.sbomJson], {type: 'application/json'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'alx-sbom-cyclonedx.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  if (view === 'securedev') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div>
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Secure Development & AppSec Center
          </p>
          <h1 className="mt-1 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            10-Language Secure Coding Hub, SAST/DAST/SCA & SBOM Generator
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Compare vulnerable vs. hardened patterns across 10 languages, audit code with Jarvis AI,
            scan dependencies, and export CycloneDX SBOM manifests.
          </p>
        </div>

        {/* Language Selector Bar */}
        <div className="mt-6 flex flex-wrap gap-1.5">
          {SECURE_LANG_GUIDES.map((lang) => (
            <button
              key={lang.id}
              type="button"
              onClick={() => setSelectedLangId(lang.id)}
              className={`rounded-lg px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap ${
                selectedLangId === lang.id
                  ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                  : 'bg-slate-100 text-slate-600 hover:text-slate-900 dark:bg-[#0B1120] dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              {lang.language}
            </button>
          ))}
        </div>

        {/* Selected Language Deep Dive */}
        <div className="mt-6 rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                SAST Toolchain: {activeLang.sastTool}
              </p>
              <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
                {activeLang.language} Secure Coding Guidelines
              </h2>
            </div>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Top Risks: {activeLang.topRisks.join(' · ')}
            </span>
          </div>

          <ul className="mt-4 grid gap-2 text-xs text-slate-600 md:grid-cols-3 dark:text-slate-300">
            {activeLang.guidelines.map((g) => (
              <li key={g} className="rounded-xl border border-slate-200 p-3 dark:border-slate-800">
                {g}
              </li>
            ))}
          </ul>

          <div className="mt-5 grid gap-4 lg:grid-cols-2">
            <div>
              <p className="text-xs font-semibold text-rose-600 dark:text-rose-400">
                Vulnerable Pattern (Avoid)
              </p>
              <pre className="mt-2 overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs text-rose-300">
                {activeLang.vulnerableExample}
              </pre>
            </div>
            <div>
              <div className="flex items-center justify-between">
                <p className="text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                  Hardened Defensive Implementation
                </p>
                <button
                  type="button"
                  onClick={() => copyText(activeLang.id, activeLang.hardenedExample)}
                  className="inline-flex items-center gap-1 text-xs text-cyan-600 hover:underline dark:text-cyan-400"
                >
                  {copiedId === activeLang.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedId === activeLang.id ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="mt-2 overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs text-emerald-300">
                {activeLang.hardenedExample}
              </pre>
            </div>
          </div>
        </div>

        {/* AI Code Review Workbench + SAST/DAST/SCA */}
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h3 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <Code2 className="h-4 w-4 text-cyan-500" />
              Interactive AI Secure Code Reviewer
            </h3>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Paste a code snippet in {activeLang.language} or any language to run a CWE-mapped vulnerability review via Jarvis AI.
            </p>
            <textarea
              rows={6}
              value={reviewSnippet}
              onChange={(e) => setReviewSnippet(e.target.value)}
              placeholder={`Paste ${activeLang.language} code to audit for injection, auth flaws, or unsafe deserialization...`}
              className="mt-3 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#05070D] dark:text-slate-100"
            />
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() =>
                  onAskJarvis(
                    `Perform a thorough ${activeLang.language} secure code review and identify CWE vulnerabilities with a hardened fix:\n\n\`\`\`${activeLang.id}\n${reviewSnippet.trim() || activeLang.vulnerableExample}\n\`\`\``,
                    'code-review',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-400 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-300"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Run AI Code Review
              </button>
              <button
                type="button"
                onClick={() => setReviewSnippet(activeLang.vulnerableExample)}
                className="rounded-xl border border-slate-200 px-3 py-2 text-xs font-medium text-slate-600 hover:text-slate-900 dark:border-slate-700 dark:text-slate-300"
              >
                Load Sample Snippet
              </button>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                <Package className="h-4 w-4 text-emerald-500" />
                Dependency Scanner & CycloneDX SBOM Generator
              </h3>
              <button
                type="button"
                onClick={downloadSbom}
                className="inline-flex items-center gap-1 text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
              >
                <Download className="h-3.5 w-3.5" />
                Export SBOM JSON
              </button>
            </div>
            <textarea
              rows={4}
              value={pkgInput}
              onChange={(e) => setPkgInput(e.target.value)}
              className="mt-3 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#05070D] dark:text-slate-100"
            />
            <div className="mt-3 divide-y divide-slate-100 text-xs dark:divide-slate-800">
              {dependencyScan.components.map((c) => (
                <div key={c.purl} className="flex items-center justify-between gap-2 py-2">
                  <div>
                    <span className="font-mono font-semibold text-slate-900 dark:text-white">
                      {c.name}@{c.version}
                    </span>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">{c.advice}</p>
                  </div>
                  <span
                    className={`font-mono font-semibold ${
                      c.status === 'Clean'
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    {c.status}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* SAST / DAST / SCA Matrix + Security Testing Checklist */}
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          <div className="grid gap-4 sm:grid-cols-3 lg:col-span-7">
            {[
              {title: 'SAST (Static Analysis)', when: 'IDE & Pull Request', desc: 'Scans source code and AST dataflows without executing the app to catch SQLi, XSS, and hardcoded secrets early.', tools: 'Semgrep · CodeQL · Bandit'},
              {title: 'DAST (Dynamic Analysis)', when: 'Staging Environment', desc: 'Exercises running HTTP/API endpoints externally to verify headers, auth boundaries, and server misconfigurations.', tools: 'OWASP ZAP · Nuclei · Burp'},
              {title: 'SCA & SBOM', when: 'Build & Container Registry', desc: 'Inventories transitive open-source packages, checks CVE/license exposure, and generates CycloneDX/SPDX attestations.', tools: 'Syft · Grype · Trivy · OSV'},
            ].map((item) => (
              <div
                key={item.title}
                className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]"
              >
                <p className="font-mono text-[11px] text-cyan-600 dark:text-cyan-400">{item.when}</p>
                <h4 className="mt-1 font-display text-base font-semibold text-slate-900 dark:text-white">
                  {item.title}
                </h4>
                <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                  {item.desc}
                </p>
                <p className="mt-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {item.tools}
                </p>
              </div>
            ))}
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-5 lg:col-span-5 dark:border-slate-800 dark:bg-[#0B1120]">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
              Release Security Testing Checklist ({checkedItems.size}/{TESTING_CHECKLIST.length})
            </h3>
            <div className="mt-3 space-y-2">
              {TESTING_CHECKLIST.map((item, idx) => {
                const done = checkedItems.has(idx);
                return (
                  <button
                    key={item}
                    type="button"
                    onClick={() =>
                      setCheckedItems((prev) => {
                        const n = new Set(prev);
                        if (n.has(idx)) n.delete(idx);
                        else n.add(idx);
                        return n;
                      })
                    }
                    className="flex w-full items-start gap-2 text-left text-xs"
                  >
                    {done ? (
                      <CheckSquare className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                    ) : (
                      <Square className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                    )}
                    <span className={done ? 'text-slate-400 line-through' : 'text-slate-700 dark:text-slate-300'}>
                      {item}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </section>
    );
  }

  // NETWORK SECURITY LAB VIEW
  const activeOsi = OSI_LAYERS.find((l) => l.layer === selectedLayer) ?? OSI_LAYERS[0];
  const packetStages = [
    {label: 'Application HTTP/2 Request', header: 'GET /api/v1/telemetry HTTP/2 · Host: soc.alxsecurity.example'},
    {label: 'TLS 1.3 AEAD Record', header: 'Cipher: TLS_AES_256_GCM_SHA384 · AuthTag: 16B Verified'},
    {label: 'TCP Segment (Port 443)', header: 'SrcPort: 54122 -> DstPort: 443 · Flags: PSH, ACK · Seq: 91824'},
    {label: 'IPv4 Packet Routing', header: 'Src: 10.24.8.14 -> Dst: 198.51.100.10 · TTL: 64 · Proto: 6'},
    {label: 'Ethernet Frame on Wire', header: 'DstMAC: 00:1B:44:11:3A:B7 · EtherType: 0x0800 · FCS Valid'},
  ];

  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div>
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Interactive Network Security Lab
          </p>
          <h1 className="mt-1 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            OSI, TCP/IP, TLS 1.3 Handshake, Firewall Simulator & Architecture Builder
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-slate-600 dark:text-slate-400">
            Explore packet encapsulation, DNS & HTTP inspection, TLS 1.3 cryptography, stateful
            firewall rule evaluation, VPN vs. Proxy design, and Zero-Trust network architecture.
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {[
            {id: 'osi' as const, label: 'OSI & Packet Flow', icon: <Layers className="h-3.5 w-3.5" />},
            {id: 'tls' as const, label: 'TLS 1.3, DNS & HTTP', icon: <Lock className="h-3.5 w-3.5" />},
            {id: 'firewall' as const, label: 'Firewall Simulator', icon: <Shield className="h-3.5 w-3.5" />},
            {id: 'arch' as const, label: 'VPN, Proxy & Builder', icon: <Network className="h-3.5 w-3.5" />},
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setNetTab(t.id)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap ${
                netTab === t.id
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

      {/* OSI & PACKET FLOW */}
      {netTab === 'osi' && (
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          <div className="space-y-2 lg:col-span-5">
            {OSI_LAYERS.map((layer) => (
              <button
                key={layer.layer}
                type="button"
                onClick={() => setSelectedLayer(layer.layer)}
                className={`flex w-full items-center justify-between rounded-xl border px-4 py-3 text-left transition-colors ${
                  selectedLayer === layer.layer
                    ? 'border-cyan-500 bg-cyan-500/10'
                    : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-[#0B1120]'
                }`}
              >
                <div className="flex items-center gap-3">
                  <span className="font-mono text-xs font-bold text-cyan-600 dark:text-cyan-400">
                    L{layer.layer}
                  </span>
                  <span className="text-sm font-semibold text-slate-900 dark:text-white">
                    {layer.name}
                  </span>
                </div>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {layer.pdu}
                </span>
              </button>
            ))}
          </div>

          <div className="space-y-6 lg:col-span-7">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                OSI Layer {activeOsi.layer} · PDU: {activeOsi.pdu}
              </p>
              <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
                {activeOsi.name} Layer Security Profile
              </h2>
              <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                Core Protocols: {activeOsi.protocols.join(' · ')}
              </p>
              <div className="mt-5 grid gap-4 sm:grid-cols-2">
                <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
                  <p className="text-xs font-semibold text-rose-600 dark:text-rose-400">
                    Common Threats
                  </p>
                  <ul className="mt-2 space-y-1 text-xs text-slate-600 dark:text-slate-300">
                    {activeOsi.threats.map((t) => (
                      <li key={t}>• {t}</li>
                    ))}
                  </ul>
                </div>
                <div className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
                  <p className="text-xs font-semibold text-emerald-600 dark:text-emerald-400">
                    Defensive Controls
                  </p>
                  <ul className="mt-2 space-y-1 text-xs text-slate-600 dark:text-slate-300">
                    {activeOsi.defenses.map((d) => (
                      <li key={d}>• {d}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>

            {/* Interactive Packet Encapsulation Simulator */}
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                  TCP/IP Packet Encapsulation Flow Simulator
                </h3>
                <button
                  type="button"
                  onClick={() => setPacketStage((s) => (s + 1) % packetStages.length)}
                  className="inline-flex items-center gap-1 rounded-lg bg-cyan-400 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-300"
                >
                  Step Next Hop
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
              <div className="mt-4 space-y-2">
                {packetStages.map((st, idx) => (
                  <button
                    key={st.label}
                    type="button"
                    onClick={() => setPacketStage(idx)}
                    className={`w-full rounded-xl border p-3 text-left transition-colors ${
                      packetStage === idx
                        ? 'border-cyan-500 bg-cyan-500/10'
                        : 'border-slate-200 dark:border-slate-800'
                    }`}
                  >
                    <p className="text-xs font-semibold text-slate-900 dark:text-white">
                      {idx + 1}. {st.label}
                    </p>
                    <p className="mt-1 font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                      {st.header}
                    </p>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TLS 1.3 HANDSHAKE, DNS & HTTP */}
      {netTab === 'tls' && (
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-7 dark:border-slate-800 dark:bg-[#0B1120]">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                TLS 1.3 Handshake Visualizer (1-RTT Perfect Forward Secrecy)
              </h2>
              <button
                type="button"
                onClick={() => setTlsStep((s) => (s % TLS_STEPS.length) + 1)}
                className="rounded-lg bg-cyan-400 px-3 py-1.5 text-xs font-semibold text-slate-950"
              >
                Step {tlsStep}/{TLS_STEPS.length}
              </button>
            </div>
            <div className="mt-4 space-y-3">
              {TLS_STEPS.map((st) => (
                <button
                  key={st.step}
                  type="button"
                  onClick={() => setTlsStep(st.step)}
                  className={`w-full rounded-xl border p-4 text-left transition-colors ${
                    tlsStep === st.step
                      ? 'border-cyan-500 bg-cyan-500/10'
                      : 'border-slate-200 dark:border-slate-800'
                  }`}
                >
                  <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                    Step {st.step} · {st.actor}
                  </p>
                  <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">
                    {st.title}
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                    {st.detail}
                  </p>
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-6 lg:col-span-5">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h3 className="flex items-center gap-2 font-display text-base font-semibold text-slate-900 dark:text-white">
                <Globe className="h-4 w-4 text-cyan-500" />
                DNSSEC Resolution Flow
              </h3>
              <div className="mt-3 space-y-2.5 text-xs">
                {DNS_STEPS.map((d) => (
                  <div key={d.hop} className="rounded-xl border border-slate-200 p-3 dark:border-slate-800">
                    <p className="font-semibold text-slate-900 dark:text-white">
                      {d.hop} · <span className="font-mono text-cyan-600 dark:text-cyan-400">{d.query}</span>
                    </p>
                    <p className="mt-1 text-slate-600 dark:text-slate-400">{d.detail}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-white">
                HTTP Security Header Blueprint
              </h3>
              <pre className="mt-3 overflow-x-auto rounded-xl bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
{`HTTP/2 200 OK
Strict-Transport-Security: max-age=63072000; includeSubDomains
Content-Security-Policy: default-src 'self'; object-src 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin`}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* INTERACTIVE FIREWALL SIMULATOR */}
      {netTab === 'firewall' && (
        <div className="mt-6 grid gap-6 lg:grid-cols-12">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-7 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Stateful Perimeter Firewall Rule Table (Top-Down First Match)
            </h2>
            <div className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
              {fwRules.map((rule) => (
                <div key={rule.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div>
                    <p className="font-mono font-semibold text-slate-900 dark:text-white">
                      #{rule.id} · {rule.proto}/{rule.port} · Source {rule.source}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400">{rule.desc}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setFwRules((prev) =>
                        prev.map((r) =>
                          r.id === rule.id
                            ? {...r, action: r.action === 'ALLOW' ? 'DENY' : 'ALLOW'}
                            : r,
                        ),
                      )
                    }
                    className={`rounded-lg px-3 py-1.5 font-mono text-xs font-semibold ${
                      rule.action === 'ALLOW'
                        ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                        : 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    {rule.action}
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-5 dark:border-slate-800 dark:bg-[#0B1120]">
            <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Test Simulated Packet
            </h3>
            <div className="mt-4 space-y-3 text-xs">
              <div>
                <label className="block font-medium text-slate-600 dark:text-slate-300">
                  Source IP Address
                </label>
                <input
                  type="text"
                  value={testSource}
                  onChange={(e) => setTestSource(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-[#05070D] dark:text-white"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-600 dark:text-slate-300">Protocol</label>
                  <select
                    value={testProto}
                    onChange={(e) => setTestProto(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-[#05070D] dark:text-white"
                  >
                    <option>TCP</option>
                    <option>UDP</option>
                  </select>
                </div>
                <div>
                  <label className="block font-medium text-slate-600 dark:text-slate-300">Destination Port</label>
                  <input
                    type="number"
                    value={testPort}
                    onChange={(e) => setTestPort(Number(e.target.value))}
                    className="mt-1 w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-slate-900 dark:border-slate-700 dark:bg-[#05070D] dark:text-white"
                  />
                </div>
              </div>
            </div>

            <div className="mt-5 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-[#05070D]">
              <p className="text-xs text-slate-500 dark:text-slate-400">Firewall Policy Verdict</p>
              <p
                className={`mt-1 font-mono text-lg font-semibold ${
                  fwEvaluation.verdict === 'ALLOW'
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-rose-600 dark:text-rose-400'
                }`}
              >
                {fwEvaluation.verdict}
              </p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                {fwEvaluation.matchedRule
                  ? `Matched Rule #${fwEvaluation.matchedRule.id}: ${fwEvaluation.matchedRule.desc}`
                  : 'No explicit allow rule matched; default-deny dropped packet.'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* VPN, PROXY & ARCHITECTURE BUILDER */}
      {netTab === 'arch' && (
        <div className="mt-6 space-y-6">
          <div className="grid gap-6 md:grid-cols-2">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">Layer 3 Encrypted Tunnel</p>
              <h3 className="mt-1 font-display text-lg font-semibold text-slate-900 dark:text-white">
                VPN Architecture (WireGuard / IPsec)
              </h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                Encapsulates IP packets inside an authenticated, encrypted tunnel across untrusted
                networks. Modern enterprises increasingly replace broad network-level VPNs with
                per-application Identity-Aware Proxies to prevent post-compromise lateral movement.
              </p>
            </div>
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <p className="font-mono text-xs text-violet-600 dark:text-violet-400">Layer 7 Inspection & Mediation</p>
              <h3 className="mt-1 font-display text-lg font-semibold text-slate-900 dark:text-white">
                Forward vs. Reverse Proxy
              </h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                Forward proxies enforce outbound egress allowlists and DLP for internal clients,
                while reverse proxies terminate TLS, hide origin topology, enforce WAF/rate limits,
                and authenticate inbound requests before forwarding to backend clusters.
              </p>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                  Interactive Zero-Trust Network Architecture Builder
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Toggle architectural layers below to validate your enterprise defense-in-depth topology.
                </p>
              </div>
              <button
                type="button"
                onClick={() =>
                  onAskJarvis(
                    `Review my custom network security architecture with these enabled controls: ${Object.entries(archBlocks)
                      .filter(([, v]) => v)
                      .map(([k]) => k)
                      .join(', ')}. Point out any architectural gaps.`,
                    'network-traffic',
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-xl bg-cyan-400 px-3.5 py-2 text-xs font-semibold text-slate-950"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Audit Topology with Jarvis
              </button>
            </div>

            <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {[
                {key: 'waf', title: 'Edge WAF & Anycast DDoS Scrubbing', layer: 'Perimeter Layer 7'},
                {key: 'iap', title: 'Identity-Aware Proxy (FIDO2 + Device Posture)', layer: 'Access Gate'},
                {key: 'mtls', title: 'SPIFFE/SPIRE Service Mesh mTLS', layer: 'East-West Workload'},
                {key: 'ids', title: 'Zeek / Suricata Telemetry Tap -> SIEM', layer: 'Detection Plane'},
                {key: 'vpn', title: 'Legacy Flat Corporate VPN Concentrator', layer: 'Legacy Risk Warning'},
                {key: 'dbSeg', title: 'Private Subnet DB Tier (No Public IP)', layer: 'Data Tier Isolation'},
              ].map((block) => (
                <button
                  key={block.key}
                  type="button"
                  onClick={() =>
                    setArchBlocks((prev) => ({...prev, [block.key]: !prev[block.key]}))
                  }
                  className={`rounded-xl border p-4 text-left transition-colors ${
                    archBlocks[block.key]
                      ? block.key === 'vpn'
                        ? 'border-amber-500 bg-amber-500/10'
                        : 'border-cyan-500 bg-cyan-500/10'
                      : 'border-slate-200 opacity-60 dark:border-slate-800'
                  }`}
                >
                  <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {block.layer} · {archBlocks[block.key] ? 'Enabled' : 'Disabled'}
                  </p>
                  <p className="mt-1 text-xs font-semibold text-slate-900 dark:text-white">
                    {block.title}
                  </p>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
