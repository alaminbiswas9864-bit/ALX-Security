import React, {useEffect, useMemo, useState} from 'react';
import QRCode from 'qrcode';
import {
  Check,
  Clock,
  Code2,
  Copy,
  FileText,
  Globe,
  Hash,
  KeyRound,
  Lock,
  Network,
  QrCode,
  RefreshCw,
  Search,
  Shield,
} from 'lucide-react';

type UtilityTab =
  | 'password'
  | 'hash'
  | 'encoding'
  | 'developer'
  | 'network'
  | 'live-probes';

const COMMON_PORTS: Array<{port: number; proto: string; service: string; note: string}> = [
  {port: 22, proto: 'TCP', service: 'SSH', note: 'Enforce key-only auth, disable root password login, restrict by VPN/bastion.'},
  {port: 53, proto: 'TCP/UDP', service: 'DNS', note: 'Restrict zone transfers (AXFR) and adopt DNSSEC / DoT / DoH.'},
  {port: 80, proto: 'TCP', service: 'HTTP', note: 'Redirect 301 permanently to HTTPS with strict HSTS.'},
  {port: 443, proto: 'TCP/UDP', service: 'HTTPS / QUIC', note: 'Enforce TLS 1.3 or hardened TLS 1.2 with modern AEAD ciphers.'},
  {port: 445, proto: 'TCP', service: 'SMB', note: 'Block from public internet; enforce SMBv3 signing and encryption internally.'},
  {port: 3306, proto: 'TCP', service: 'MySQL', note: 'Bind strictly to private VLAN/socket; never expose to 0.0.0.0 publicly.'},
  {port: 3389, proto: 'TCP/UDP', service: 'RDP', note: 'Require Network Level Authentication (NLA) behind Zero-Trust gateway.'},
  {port: 5432, proto: 'TCP', service: 'PostgreSQL', note: 'Use SCRAM-SHA-256 authentication, TLS, and private Cloud SQL Auth Proxy.'},
  {port: 6379, proto: 'TCP', service: 'Redis', note: 'Enforce ACLs, TLS, and internal-only binding; disable dangerous commands.'},
  {port: 6443, proto: 'TCP', service: 'Kubernetes API', note: 'Restrict control-plane CIDR access, enable audit logging and RBAC.'},
  {port: 8443, proto: 'TCP', service: 'Alt HTTPS / Admin', note: 'Isolate administrative consoles behind identity-aware proxies.'},
  {port: 27017, proto: 'TCP', service: 'MongoDB', note: 'Enable authentication, TLS, and private VPC peering.'},
];

function calculatePasswordStrength(pwd: string) {
  let pool = 0;
  if (/[a-z]/.test(pwd)) pool += 26;
  if (/[A-Z]/.test(pwd)) pool += 26;
  if (/[0-9]/.test(pwd)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) pool += 32;
  const entropy = pwd.length > 0 && pool > 0 ? Math.round(pwd.length * Math.log2(pool)) : 0;
  let label = 'Weak';
  let color = 'text-rose-500';
  if (entropy >= 90) {
    label = 'Enterprise Strong';
    color = 'text-emerald-500';
  } else if (entropy >= 65) {
    label = 'Strong';
    color = 'text-cyan-500';
  } else if (entropy >= 45) {
    label = 'Moderate';
    color = 'text-amber-500';
  }
  return {entropy, label, color};
}

function identifyHash(raw: string): string[] {
  const s = raw.trim();
  if (!s) return [];
  const matches: string[] = [];
  if (/^\$argon2(id|i|d)\$/.test(s)) matches.push('Argon2 (Memory-Hard KDF — Recommended)');
  if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(s)) matches.push('bcrypt (Adaptive Password Hash)');
  if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(s)) matches.push('JSON Web Token (JWT)');
  if (/^[a-fA-F0-9]{32}$/.test(s)) matches.push('MD5 / NTLM (128-bit hex — Legacy)');
  if (/^[a-fA-F0-9]{40}$/.test(s)) matches.push('SHA-1 / RIPEMD-160 (160-bit hex — Deprecated for signatures)');
  if (/^[a-fA-F0-9]{64}$/.test(s)) matches.push('SHA-256 / SHA3-256 / BLAKE2s (256-bit hex)');
  if (/^[a-fA-F0-9]{96}$/.test(s)) matches.push('SHA-384 (384-bit hex)');
  if (/^[a-fA-F0-9]{128}$/.test(s)) matches.push('SHA-512 / SHA3-512 / Whirlpool (512-bit hex)');
  if (matches.length === 0) matches.push('Unrecognized format — verify hex/Base64 encoding or salt prefix.');
  return matches;
}

function ipToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255 || p === '') return null;
    val = (val << 8) | n;
  }
  return val >>> 0;
}

function intToIp(n: number): string {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function classifyIp(ip: string): string {
  const num = ipToInt(ip);
  if (num === null) return 'Enter a valid IPv4 address (e.g. 10.24.0.15 or 1.1.1.1).';
  const a = (num >>> 24) & 255;
  const b = (num >>> 16) & 255;
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
    return 'Private RFC 1918 Internal Network Address';
  }
  if (a === 127) return 'Loopback Interface (RFC 1122)';
  if (a === 169 && b === 254) return 'Link-Local / Cloud Instance Metadata Range (RFC 3927)';
  if (a === 100 && b >= 64 && b <= 127) return 'Carrier-Grade NAT Shared Space (RFC 6598)';
  if (a >= 224 && a <= 239) return 'Multicast Address Space';
  return 'Globally Routable Public IPv4 Address';
}

export const OnlineUtilitiesSection: React.FC = () => {
  const [tab, setTab] = useState<UtilityTab>('password');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Password Generator & Checker
  const [pwdLen, setPwdLen] = useState(20);
  const [useUpper, setUseUpper] = useState(true);
  const [useDigits, setUseDigits] = useState(true);
  const [useSymbols, setUseSymbols] = useState(true);
  const [generatedPwd, setGeneratedPwd] = useState('');
  const [checkPwd, setCheckPwd] = useState('ALX#ZeroTrust!2026');

  // Hash Generator & Identifier
  const [hashInput, setHashInput] = useState('ALX Security Integrity Check');
  const [hashes, setHashes] = useState<Record<string, string>>({});
  const [identifyInput, setIdentifyInput] = useState('');

  // Base64 & JWT Decoder
  const [b64Text, setB64Text] = useState('ALX Security Zero-Trust Payload');
  const [b64Encoded, setB64Encoded] = useState('');
  const [b64Error, setB64Error] = useState('');
  const [jwtInput, setJwtInput] = useState(
    'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbHgtYW5hbHlzdC0wMSIsInJvbGUiOiJzZWN1cml0eV9hcmNoaXRlY3QiLCJpc3MiOiJhbHgtc2VjdXJpdHkiLCJleHAiOjE5MjQ5MDU2MDB9.signature_placeholder',
  );

  // Developer Utilities (JSON, Regex, Markdown, Timestamp, UUID, QR)
  const [jsonInput, setJsonInput] = useState('{"service":"alx-gateway","tls":"1.3","zeroTrust":true}');
  const [jsonOutput, setJsonOutput] = useState('');
  const [jsonError, setJsonError] = useState('');
  const [regexPattern, setRegexPattern] = useState('\\b(?:CVE-\\d{4}-\\d{4,7})\\b');
  const [regexFlags, setRegexFlags] = useState('gi');
  const [regexSample, setRegexSample] = useState(
    'Patch CVE-2026-21408 and CVE-2026-19842 immediately per CISA KEV advisory.',
  );
  const [mdInput, setMdInput] = useState(
    '# Incident Triage Summary\n\n- Scope: Production Edge Gateway\n- Action: Enforced TLS 1.3 and rotated session keys\n- Status: Contained',
  );
  const [epochInput, setEpochInput] = useState(String(Math.floor(Date.now() / 1000)));
  const [uuidList, setUuidList] = useState<string[]>([]);
  const [qrInput, setQrInput] = useState('https://alxsecurity.example/verify');
  const [qrDataUrl, setQrDataUrl] = useState('');

  // Network & CIDR
  const [cidrInput, setCidrInput] = useState('10.24.64.0/20');
  const [portQuery, setPortQuery] = useState('');
  const [ipLookupInput, setIpLookupInput] = useState('10.24.64.15');

  // Live Backend Probes (DNS, SSL, HTTP Headers)
  const [probeDomain, setProbeDomain] = useState('cloudflare.com');
  const [dnsLoading, setDnsLoading] = useState(false);
  const [dnsResult, setDnsResult] = useState<Record<string, unknown> | null>(null);
  const [sslLoading, setSslLoading] = useState(false);
  const [sslResult, setSslResult] = useState<Record<string, unknown> | null>(null);
  const [httpLoading, setHttpLoading] = useState(false);
  const [httpResult, setHttpResult] = useState<Record<string, unknown> | null>(null);
  const [probeError, setProbeError] = useState('');

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(key);
      window.setTimeout(() => setCopiedId(null), 1600);
    } catch {
      // Ignore clipboard failures
    }
  };

  const generatePassword = () => {
    let chars = 'abcdefghijklmnopqrstuvwxyz';
    if (useUpper) chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (useDigits) chars += '0123456789';
    if (useSymbols) chars += '!@#$%^&*()-_=+[]{}|;:,.?';
    const arr = new Uint32Array(pwdLen);
    crypto.getRandomValues(arr);
    let out = '';
    for (let i = 0; i < pwdLen; i++) {
      out += chars[arr[i] % chars.length];
    }
    setGeneratedPwd(out);
  };

  useEffect(() => {
    generatePassword();
    setUuidList(Array.from({length: 4}, () => crypto.randomUUID()));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    let active = true;
    const computeHashes = async () => {
      const enc = new TextEncoder().encode(hashInput);
      const algos = ['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'];
      const results: Record<string, string> = {};
      for (const alg of algos) {
        const buf = await crypto.subtle.digest(alg, enc);
        results[alg] = Array.from(new Uint8Array(buf))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
      if (active) setHashes(results);
    };
    computeHashes();
    return () => {
      active = false;
    };
  }, [hashInput]);

  useEffect(() => {
    let active = true;
    if (!qrInput.trim()) {
      setQrDataUrl('');
      return;
    }
    QRCode.toDataURL(qrInput, {
      width: 220,
      margin: 2,
      color: {dark: '#05070D', light: '#FFFFFF'},
    })
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => {
        if (active) setQrDataUrl('');
      });
    return () => {
      active = false;
    };
  }, [qrInput]);

  const jwtDecoded = useMemo(() => {
    try {
      const parts = jwtInput.trim().split('.');
      if (parts.length < 2) return {error: 'Invalid JWT: expected header.payload.signature'};
      const decodePart = (segment: string) => {
        const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
        const json = decodeURIComponent(
          Array.prototype.map
            .call(atob(padded), (c: string) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
            .join(''),
        );
        return JSON.parse(json);
      };
      const header = decodePart(parts[0]);
      const payload = decodePart(parts[1]);
      const exp = typeof payload.exp === 'number' ? new Date(payload.exp * 1000).toISOString() : null;
      const isExpired = typeof payload.exp === 'number' ? payload.exp * 1000 < Date.now() : false;
      return {header, payload, exp, isExpired, algWarning: header.alg === 'none'};
    } catch {
      return {error: 'Unable to parse JWT Base64URL segments.'};
    }
  }, [jwtInput]);

  const cidrResult = useMemo(() => {
    const [ipStr, prefixStr] = cidrInput.trim().split('/');
    const ipNum = ipToInt(ipStr || '');
    const prefix = Number(prefixStr);
    if (ipNum === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
      return null;
    }
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    const wildcard = (~mask) >>> 0;
    const network = (ipNum & mask) >>> 0;
    const broadcast = (network | wildcard) >>> 0;
    const total = Math.pow(2, 32 - prefix);
    const usable = prefix >= 31 ? total : Math.max(0, total - 2);
    return {
      network: intToIp(network),
      broadcast: intToIp(broadcast),
      netmask: intToIp(mask),
      wildcard: intToIp(wildcard),
      firstHost: prefix >= 31 ? intToIp(network) : intToIp(network + 1),
      lastHost: prefix >= 31 ? intToIp(broadcast) : intToIp(broadcast - 1),
      totalAddresses: total.toLocaleString(),
      usableHosts: usable.toLocaleString(),
    };
  }, [cidrInput]);

  const regexMatches = useMemo(() => {
    try {
      const re = new RegExp(regexPattern, regexFlags);
      return {matches: Array.from(regexSample.matchAll(re)).map((m) => m[0]), error: ''};
    } catch (e) {
      return {matches: [], error: e instanceof Error ? e.message : 'Invalid expression'};
    }
  }, [regexPattern, regexFlags, regexSample]);

  const filteredPorts = useMemo(() => {
    const q = portQuery.trim().toLowerCase();
    if (!q) return COMMON_PORTS;
    return COMMON_PORTS.filter(
      (p) =>
        String(p.port).includes(q) ||
        p.service.toLowerCase().includes(q) ||
        p.note.toLowerCase().includes(q),
    );
  }, [portQuery]);

  const runLiveProbe = async (type: 'dns' | 'ssl' | 'http-status') => {
    setProbeError('');
    if (type === 'dns') setDnsLoading(true);
    if (type === 'ssl') setSslLoading(true);
    if (type === 'http-status') setHttpLoading(true);

    try {
      const res = await fetch(`/api/network/${type}`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({domain: probeDomain}),
      });
      const data = await res.json();
      if (!res.ok) {
        setProbeError(data.error || 'Probe failed.');
      } else {
        if (type === 'dns') setDnsResult(data);
        if (type === 'ssl') setSslResult(data);
        if (type === 'http-status') setHttpResult(data);
      }
    } catch {
      setProbeError('Network request failed.');
    } finally {
      if (type === 'dns') setDnsLoading(false);
      if (type === 'ssl') setSslLoading(false);
      if (type === 'http-status') setHttpLoading(false);
    }
  };

  const strength = calculatePasswordStrength(checkPwd);

  const TABS: Array<{id: UtilityTab; label: string; icon: React.ReactNode}> = [
    {id: 'password', label: 'Passwords', icon: <KeyRound className="h-4 w-4" />},
    {id: 'hash', label: 'Hashes', icon: <Hash className="h-4 w-4" />},
    {id: 'encoding', label: 'Base64 & JWT', icon: <Lock className="h-4 w-4" />},
    {id: 'developer', label: 'Dev, UUID & QR', icon: <Code2 className="h-4 w-4" />},
    {id: 'network', label: 'Subnet, CIDR & Ports', icon: <Network className="h-4 w-4" />},
    {id: 'live-probes', label: 'Live DNS, TLS & HTTP', icon: <Globe className="h-4 w-4" />},
  ];

  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      <div className="max-w-3xl">
        <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
          Online Security Utilities
        </p>
        <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
          Cryptographic, Network & Diagnostic Workbench
        </h1>
        <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-300">
          21 real-time utilities engineered for security analysts: browser-local Web Crypto
          generators, JWT and hash inspection, CIDR subnet math, and live SSRF-hardened DNS, TLS
          certificate, and HTTP security header checks.
        </p>
      </div>

      {/* Segmented Navigation */}
      <div className="mt-8 flex items-center gap-1.5 overflow-x-auto rounded-xl border border-slate-200 bg-slate-100/80 p-1.5 dark:border-slate-800 dark:bg-[#0B1120]">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              tab === t.id
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
            }`}
          >
            {t.icon}
            {t.label}
          </button>
        ))}
      </div>

      {/* TAB 1: Passwords */}
      {tab === 'password' && (
        <div className="mt-8 grid gap-6 lg:grid-cols-2">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              CSPRNG Password Generator
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Generated locally via Web Crypto API (crypto.getRandomValues). Never transmitted.
            </p>

            <div className="mt-4 flex items-center gap-2 rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              <code className="flex-1 break-all font-mono text-sm text-cyan-700 dark:text-cyan-300">
                {generatedPwd}
              </code>
              <button
                type="button"
                onClick={() => copyText('pwd', generatedPwd)}
                className="rounded-lg p-2 text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800"
                aria-label="Copy password"
              >
                {copiedId === 'pwd' ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
              </button>
              <button
                type="button"
                onClick={generatePassword}
                className="rounded-lg p-2 text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800"
                aria-label="Regenerate password"
              >
                <RefreshCw className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-5 space-y-4">
              <div>
                <div className="flex justify-between text-xs text-slate-600 dark:text-slate-300">
                  <span>Length</span>
                  <span className="font-mono tabular-nums">{pwdLen} characters</span>
                </div>
                <input
                  type="range"
                  min={10}
                  max={64}
                  value={pwdLen}
                  onChange={(e) => setPwdLen(Number(e.target.value))}
                  className="mt-2 w-full accent-cyan-400"
                />
              </div>

              <div className="flex flex-wrap gap-4 text-xs text-slate-700 dark:text-slate-300">
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={useUpper} onChange={(e) => setUseUpper(e.target.checked)} className="accent-cyan-400" />
                  Uppercase (A–Z)
                </label>
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={useDigits} onChange={(e) => setUseDigits(e.target.checked)} className="accent-cyan-400" />
                  Numbers (0–9)
                </label>
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={useSymbols} onChange={(e) => setUseSymbols(e.target.checked)} className="accent-cyan-400" />
                  Symbols (!@#$)
                </label>
              </div>

              <button
                type="button"
                onClick={generatePassword}
                className="rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
              >
                Generate New Secret
              </button>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Password Entropy & Strength Analyzer
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Evaluates Shannon character-set entropy locally in your browser.
            </p>
            <input
              type="text"
              value={checkPwd}
              onChange={(e) => setCheckPwd(e.target.value)}
              placeholder="Enter passphrase to analyze..."
              className="mt-4 w-full rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 font-mono text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
            />
            <div className="mt-5 grid grid-cols-2 gap-4 border-t border-slate-200 pt-5 dark:border-slate-800">
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Estimated Entropy</p>
                <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
                  {strength.entropy} bits
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Classification</p>
                <p className={`mt-1 font-display text-xl font-semibold ${strength.color}`}>
                  {strength.label}
                </p>
              </div>
            </div>
            <p className="mt-4 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
              NIST SP 800-63B recommends prioritizing length (16+ characters), screening against
              known compromised breach corpora, and storing credentials with Argon2id.
            </p>
          </div>
        </div>
      )}

      {/* TAB 2: Hashes */}
      {tab === 'hash' && (
        <div className="mt-8 grid gap-6 lg:grid-cols-2">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Cryptographic Hash Generator
            </h2>
            <textarea
              rows={3}
              value={hashInput}
              onChange={(e) => setHashInput(e.target.value)}
              className="mt-4 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              placeholder="Enter text to compute SHA digests..."
            />
            <div className="mt-4 space-y-3">
              {Object.entries(hashes).map(([alg, val]) => (
                <div key={alg} className="rounded-xl border border-slate-200 p-3 dark:border-slate-800">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono font-semibold text-cyan-600 dark:text-cyan-400">
                      {alg}
                    </span>
                    <button
                      type="button"
                      onClick={() => copyText(alg, val)}
                      className="inline-flex items-center gap-1 text-slate-500 hover:text-cyan-500"
                    >
                      {copiedId === alg ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedId === alg ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <p className="mt-1 break-all font-mono text-[11px] text-slate-600 dark:text-slate-300">
                    {val}
                  </p>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Hash & Token Identifier
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Paste a hex digest, PHC string ($argon2id$, $2b$), or JWT to identify its format.
            </p>
            <textarea
              rows={4}
              value={identifyInput}
              onChange={(e) => setIdentifyInput(e.target.value)}
              placeholder="Paste hash string (e.g. 64-character SHA-256 hex or $argon2id$...)"
              className="mt-4 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
            />
            <div className="mt-4 space-y-2">
              {identifyHash(identifyInput).map((match, i) => (
                <div
                  key={i}
                  className="rounded-xl border border-cyan-500/30 bg-cyan-500/5 px-4 py-3 text-sm font-medium text-slate-800 dark:text-cyan-200"
                >
                  {match}
                </div>
              ))}
              {!identifyInput.trim() && (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Tip: Copy any digest from the left panel and paste it here to verify detection.
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Base64 & JWT */}
      {tab === 'encoding' && (
        <div className="mt-8 grid gap-6 lg:grid-cols-2">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Base64 Encode & Decode
            </h2>
            <textarea
              rows={3}
              value={b64Text}
              onChange={(e) => setB64Text(e.target.value)}
              placeholder="Plaintext input..."
              className="mt-4 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
            />
            <div className="mt-3 flex gap-2">
              <button
                type="button"
                onClick={() => {
                  try {
                    setB64Error('');
                    const bytes = new TextEncoder().encode(b64Text);
                    const bin = Array.from(bytes, (b) => String.fromCharCode(b)).join('');
                    setB64Encoded(btoa(bin));
                  } catch {
                    setB64Error('Encoding failed.');
                  }
                }}
                className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white dark:bg-cyan-400 dark:text-slate-950"
              >
                Encode to Base64
              </button>
              <button
                type="button"
                onClick={() => {
                  try {
                    setB64Error('');
                    const bin = atob(b64Encoded.trim());
                    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
                    setB64Text(new TextDecoder().decode(bytes));
                  } catch {
                    setB64Error('Invalid Base64 input string.');
                  }
                }}
                className="rounded-lg border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                Decode Base64
              </button>
            </div>
            <textarea
              rows={3}
              value={b64Encoded}
              onChange={(e) => setB64Encoded(e.target.value)}
              placeholder="Base64 output / input..."
              className="mt-3 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-cyan-700 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-cyan-300"
            />
            {b64Error && <p className="mt-2 text-xs text-rose-500">{b64Error}</p>}
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              JWT Inspector & Security Audit
            </h2>
            <textarea
              rows={3}
              value={jwtInput}
              onChange={(e) => setJwtInput(e.target.value)}
              className="mt-4 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
            />
            {'error' in jwtDecoded ? (
              <p className="mt-3 text-xs text-rose-500">{jwtDecoded.error}</p>
            ) : (
              <div className="mt-4 space-y-3">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Header</p>
                    <pre className="mt-1 overflow-x-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-cyan-300">
                      {JSON.stringify(jwtDecoded.header, null, 2)}
                    </pre>
                  </div>
                  <div>
                    <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Payload</p>
                    <pre className="mt-1 overflow-x-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                      {JSON.stringify(jwtDecoded.payload, null, 2)}
                    </pre>
                  </div>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400">
                  {jwtDecoded.exp ? `Expires: ${jwtDecoded.exp} (${jwtDecoded.isExpired ? 'Expired' : 'Active'})` : 'No exp claim present — always enforce short expiration.'}
                  {jwtDecoded.algWarning ? ' · CRITICAL: alg=none detected!' : ''}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: Developer, UUID & QR */}
      {tab === 'developer' && (
        <div className="mt-8 grid gap-6 lg:grid-cols-2">
          {/* JSON Formatter */}
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              JSON Formatter & Validator
            </h2>
            <textarea
              rows={4}
              value={jsonInput}
              onChange={(e) => setJsonInput(e.target.value)}
              className="mt-3 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
            />
            <div className="mt-3 flex gap-2">
              <button
                type="button"
                onClick={() => {
                  try {
                    setJsonError('');
                    setJsonOutput(JSON.stringify(JSON.parse(jsonInput), null, 2));
                  } catch (e) {
                    setJsonError(e instanceof Error ? e.message : 'Invalid JSON');
                  }
                }}
                className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white dark:bg-cyan-400 dark:text-slate-950"
              >
                Pretty Format
              </button>
              <button
                type="button"
                onClick={() => {
                  try {
                    setJsonError('');
                    setJsonOutput(JSON.stringify(JSON.parse(jsonInput)));
                  } catch (e) {
                    setJsonError(e instanceof Error ? e.message : 'Invalid JSON');
                  }
                }}
                className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 dark:border-slate-700 dark:text-slate-200"
              >
                Minify
              </button>
            </div>
            {jsonError && <p className="mt-2 text-xs text-rose-500">{jsonError}</p>}
            {jsonOutput && (
              <pre className="mt-3 overflow-x-auto rounded-xl bg-slate-950 p-3 font-mono text-xs text-cyan-200">
                {jsonOutput}
              </pre>
            )}
          </div>

          {/* Regex Tester */}
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Regex Pattern Tester
            </h2>
            <div className="mt-3 flex gap-2">
              <input
                type="text"
                value={regexPattern}
                onChange={(e) => setRegexPattern(e.target.value)}
                className="flex-1 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
              <input
                type="text"
                value={regexFlags}
                onChange={(e) => setRegexFlags(e.target.value)}
                className="w-16 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <textarea
              rows={3}
              value={regexSample}
              onChange={(e) => setRegexSample(e.target.value)}
              className="mt-3 w-full rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
            />
            {regexMatches.error ? (
              <p className="mt-2 text-xs text-rose-500">{regexMatches.error}</p>
            ) : (
              <p className="mt-3 font-mono text-xs text-emerald-600 dark:text-emerald-400">
                Matches ({regexMatches.matches.length}): {regexMatches.matches.join(' · ') || 'None'}
              </p>
            )}
          </div>

          {/* Timestamp & UUID */}
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <Clock className="h-4 w-4 text-cyan-500" />
              Unix Timestamp & UUID v4 Generator
            </h2>
            <div className="mt-3 flex items-center gap-2">
              <input
                type="text"
                value={epochInput}
                onChange={(e) => setEpochInput(e.target.value)}
                className="flex-1 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 tabular-nums dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
              <button
                type="button"
                onClick={() => setEpochInput(String(Math.floor(Date.now() / 1000)))}
                className="rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 dark:border-slate-700 dark:text-slate-200"
              >
                Now
              </button>
            </div>
            <p className="mt-2 font-mono text-xs text-slate-600 dark:text-slate-300">
              UTC:{' '}
              {Number.isFinite(Number(epochInput))
                ? new Date(Number(epochInput) * 1000).toUTCString()
                : 'Invalid Unix timestamp'}
            </p>

            <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Cryptographic UUID v4 Batch
                </span>
                <button
                  type="button"
                  onClick={() => setUuidList(Array.from({length: 4}, () => crypto.randomUUID()))}
                  className="text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                >
                  Regenerate
                </button>
              </div>
              <div className="mt-2 space-y-1.5">
                {uuidList.map((u) => (
                  <div key={u} className="flex items-center justify-between rounded-lg bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-700 dark:bg-slate-950 dark:text-slate-300">
                    <span>{u}</span>
                    <button type="button" onClick={() => copyText(u, u)} aria-label="Copy UUID">
                      {copiedId === u ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5 text-slate-400" />}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Markdown Preview & QR Code */}
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <QrCode className="h-4 w-4 text-cyan-500" />
              QR Generator & Markdown Preview
            </h2>
            <div className="mt-3 flex flex-col gap-4 sm:flex-row sm:items-center">
              <div className="flex-1">
                <label className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  QR Payload (URL, TOTP URI, or Verification Code)
                </label>
                <input
                  type="text"
                  value={qrInput}
                  onChange={(e) => setQrInput(e.target.value)}
                  className="mt-1.5 w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>
              {qrDataUrl && (
                <img
                  src={qrDataUrl}
                  alt="Generated QR code"
                  className="h-28 w-28 shrink-0 rounded-xl border border-slate-200 bg-white p-1.5"
                />
              )}
            </div>

            <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
              <p className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                <FileText className="h-3.5 w-3.5 text-cyan-500" />
                Markdown Notes Preview
              </p>
              <div className="mt-2 grid gap-3 sm:grid-cols-2">
                <textarea
                  rows={4}
                  value={mdInput}
                  onChange={(e) => setMdInput(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 bg-slate-50 p-2.5 font-mono text-xs text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
                />
                <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs leading-relaxed text-slate-700 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                  {mdInput.split('\n').map((line, i) => {
                    if (line.startsWith('# ')) {
                      return (
                        <p key={i} className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                          {line.slice(2)}
                        </p>
                      );
                    }
                    if (line.startsWith('- ')) {
                      return <p key={i} className="mt-1">• {line.slice(2)}</p>;
                    }
                    return line ? <p key={i} className="mt-1">{line}</p> : null;
                  })}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: Subnet, CIDR, IP & Ports */}
      {tab === 'network' && (
        <div className="mt-8 grid gap-6 lg:grid-cols-12">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-5 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              CIDR & Subnet Calculator
            </h2>
            <input
              type="text"
              value={cidrInput}
              onChange={(e) => setCidrInput(e.target.value)}
              placeholder="e.g. 10.24.64.0/20"
              className="mt-3 w-full rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 font-mono text-sm text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
            />
            {cidrResult ? (
              <dl className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
                {[
                  ['Network Address', cidrResult.network],
                  ['Broadcast Address', cidrResult.broadcast],
                  ['Subnet Mask', cidrResult.netmask],
                  ['Wildcard Mask', cidrResult.wildcard],
                  ['Usable Host Range', `${cidrResult.firstHost} – ${cidrResult.lastHost}`],
                  ['Total IPs', cidrResult.totalAddresses],
                  ['Usable Hosts', cidrResult.usableHosts],
                ].map(([label, val]) => (
                  <div key={label} className="flex justify-between py-2.5">
                    <dt className="text-slate-500 dark:text-slate-400">{label}</dt>
                    <dd className="font-mono font-medium text-slate-900 tabular-nums dark:text-cyan-300">
                      {val}
                    </dd>
                  </div>
                ))}
              </dl>
            ) : (
              <p className="mt-3 text-xs text-rose-500">Enter a valid IPv4 CIDR block (e.g. 192.168.1.0/24).</p>
            )}

            <div className="mt-6 border-t border-slate-200 pt-5 dark:border-slate-800">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                IPv4 Space Classifier
              </h3>
              <input
                type="text"
                value={ipLookupInput}
                onChange={(e) => setIpLookupInput(e.target.value)}
                className="mt-2 w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
              <p className="mt-2 text-xs font-medium text-cyan-700 dark:text-cyan-300">
                {classifyIp(ipLookupInput)}
              </p>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-7 dark:border-slate-800 dark:bg-[#0B1120]">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
                Port Lookup & Hardening Reference
              </h2>
              <div className="relative w-56">
                <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={portQuery}
                  onChange={(e) => setPortQuery(e.target.value)}
                  placeholder="Filter port or service..."
                  className="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pr-3 pl-8 text-xs text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="py-2.5 pr-3 font-medium">Port</th>
                    <th className="py-2.5 pr-3 font-medium">Protocol</th>
                    <th className="py-2.5 pr-3 font-medium">Service</th>
                    <th className="py-2.5 font-medium">Defensive Guidance</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                  {filteredPorts.map((item) => (
                    <tr key={item.port}>
                      <td className="py-2.5 pr-3 font-mono font-semibold text-cyan-600 tabular-nums dark:text-cyan-400">
                        {item.port}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-500 dark:text-slate-400">
                        {item.proto}
                      </td>
                      <td className="py-2.5 pr-3 font-medium text-slate-900 dark:text-white">
                        {item.service}
                      </td>
                      <td className="py-2.5 text-slate-600 dark:text-slate-300">{item.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: Live DNS, TLS Certificate & HTTP Security Header Probes */}
      {tab === 'live-probes' && (
        <div className="mt-8 space-y-6">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <div className="flex-1">
                <label className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  Authorized Public Domain (SSRF-protected server inspection)
                </label>
                <input
                  type="text"
                  value={probeDomain}
                  onChange={(e) => setProbeDomain(e.target.value)}
                  placeholder="cloudflare.com"
                  className="mt-1.5 w-full rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 font-mono text-sm text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={dnsLoading}
                  onClick={() => runLiveProbe('dns')}
                  className="rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300 whitespace-nowrap"
                >
                  {dnsLoading ? 'Querying...' : 'DNS Lookup'}
                </button>
                <button
                  type="button"
                  disabled={sslLoading}
                  onClick={() => runLiveProbe('ssl')}
                  className="rounded-xl border border-slate-300 px-4 py-2.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  {sslLoading ? 'Inspecting...' : 'SSL & Cert Decode'}
                </button>
                <button
                  type="button"
                  disabled={httpLoading}
                  onClick={() => runLiveProbe('http-status')}
                  className="rounded-xl border border-slate-300 px-4 py-2.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  {httpLoading ? 'Probing...' : 'HTTP Headers'}
                </button>
              </div>
            </div>
            {probeError && <p className="mt-3 text-xs text-rose-500">{probeError}</p>}
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h3 className="flex items-center gap-2 font-display text-base font-semibold text-slate-900 dark:text-white">
                <Globe className="h-4 w-4 text-cyan-500" />
                Live DNS Records
              </h3>
              {dnsResult ? (
                <pre className="mt-3 max-h-72 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-cyan-200">
                  {JSON.stringify(dnsResult, null, 2)}
                </pre>
              ) : (
                <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                  Click DNS Lookup to query live A, AAAA, MX, TXT, and NS records.
                </p>
              )}
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h3 className="flex items-center gap-2 font-display text-base font-semibold text-slate-900 dark:text-white">
                <Shield className="h-4 w-4 text-emerald-500" />
                TLS Certificate Inspector
              </h3>
              {sslResult ? (
                <pre className="mt-3 max-h-72 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-emerald-200">
                  {JSON.stringify(sslResult, null, 2)}
                </pre>
              ) : (
                <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                  Click SSL & Cert Decode to inspect TLS protocol, cipher suite, issuer, and SHA-256 fingerprint.
                </p>
              )}
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h3 className="flex items-center gap-2 font-display text-base font-semibold text-slate-900 dark:text-white">
                <Lock className="h-4 w-4 text-violet-500" />
                HTTP Security Headers
              </h3>
              {httpResult ? (
                <pre className="mt-3 max-h-72 overflow-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] text-violet-200">
                  {JSON.stringify(httpResult, null, 2)}
                </pre>
              ) : (
                <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                  Click HTTP Headers to inspect status code, latency, HSTS, CSP, and framing protections.
                </p>
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
