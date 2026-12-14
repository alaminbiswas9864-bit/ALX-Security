import React, {useEffect, useMemo, useRef, useState} from 'react';
import {
  ArrowRight,
  BookOpen,
  Bot,
  Cloud,
  Code2,
  FlaskConical,
  Globe,
  HardDrive,
  Search,
  ShieldAlert,
  Sparkles,
  Terminal,
  Wrench,
  X,
} from 'lucide-react';
import {CYBER_LABS, type SectionId} from '../data/platformData';
import {SECURITY_TOOLS} from '../data/toolsData';
import {THREAT_ADVISORIES} from '../data/intelligenceData';
import {
  CLOUD_SECURITY_MODULES,
  ENTERPRISE_INTEGRATIONS,
  FORENSICS_DOMAINS,
  SECURE_LANG_GUIDES,
} from '../data/centersData';

interface CommandItem {
  id: string;
  label: string;
  meta: string;
  category:
    | 'AI Copilot'
    | 'Navigation'
    | 'Cyber Lab'
    | 'Security Tool'
    | 'Threat Advisory'
    | 'Forensics & Cloud'
    | 'Secure Dev'
    | 'Action';
  onSelect: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (section: SectionId) => void;
  onOpenJarvis: (prompt?: string, mode?: string) => void;
  onToggleTheme: () => void;
  onSelectTool?: (toolId: string) => void;
  onSelectLab?: (labId: string) => void;
}

const NAV_ITEMS: Array<{id: SectionId; label: string; meta: string}> = [
  {id: 'home', label: 'Overview & 3D Cyber Studio', meta: 'Hero · 4-Mode 3D WebGL Visualizer'},
  {id: 'dashboard', label: 'SOC 2.0 Operations Center', meta: 'Alerts · Cases · Sigma/YARA · MITRE Navigator'},
  {id: 'threats', label: 'Threat Intelligence 2.0', meta: 'CVEs · CVSS/EPSS · CWE/CAPEC · Ransomware'},
  {id: 'forensics', label: 'Digital Forensics Center', meta: '11 DFIR Disciplines · Chain of Custody · Timeline'},
  {id: 'cloud', label: 'Cloud Security Center', meta: 'AWS · Azure · GCP · Docker · K8s · Terraform'},
  {id: 'securedev', label: 'Secure Development Center', meta: '10 Languages · SAST/DAST/SCA · CycloneDX SBOM'},
  {id: 'netlab', label: 'Network Security Lab', meta: 'OSI · TLS 1.3 · Firewall · Zero-Trust Builder'},
  {id: 'labs', label: 'Interactive Cyber Labs', meta: '18 Defensive Labs · XP & Badges'},
  {id: 'tools', label: 'Security Tool Encyclopedia', meta: '41 Documented Industry Tools'},
  {id: 'utilities', label: 'Online Security Utilities', meta: 'Crypto · JWT · CIDR · Live DNS/TLS'},
  {id: 'research', label: 'Research Center', meta: 'OWASP · MITRE ATT&CK · NIST CSF'},
  {id: 'knowledge', label: 'Hacker Knowledge Base', meta: 'Historical & APT Defensive Analysis'},
  {id: 'news', label: 'Cyber News Center', meta: '9 Intelligence Categories & Briefings'},
  {id: 'academy', label: 'Cyber Academy 2.0', meta: '18 Paths · Skill Tree · Daily Challenges · Certs'},
  {id: 'enterprise', label: 'Enterprise Governance & Integrations', meta: 'RBAC · SSO · Audit Logs · 12 Integrations'},
  {id: 'profile', label: 'Personal Security Workspace', meta: 'Tasks · E2E Encrypted Notes · Bookmarks · Badges'},
  {id: 'services', label: 'Enterprise Services', meta: 'Zero Trust · Managed SOC · Audits'},
  {id: 'projects', label: 'Project Showcase', meta: 'Interactive Platform Modules'},
  {id: 'blog', label: 'Security Insights & Blog', meta: 'Technical Essays & Architecture'},
  {id: 'contact', label: 'Request Security Assessment', meta: 'Enterprise Advisory & Disclosure'},
];

const AI_MODES_QUICK: Array<{id: string; label: string; meta: string; mode: string; prompt?: string}> = [
  {id: 'ai-code', label: 'Jarvis: AI Secure Code Reviewer', meta: 'Audit source snippets & suggest patches', mode: 'code-review'},
  {id: 'ai-cve', label: 'Jarvis: AI CVE & EPSS Analyzer', meta: 'Prioritize CVEs & generate mitigations', mode: 'cve-analyzer'},
  {id: 'ai-phish', label: 'Jarvis: AI Phishing Email Analyzer', meta: 'Inspect headers, SPF/DKIM/DMARC & lures', mode: 'phishing-analyzer'},
  {id: 'ai-ir', label: 'Jarvis: AI Incident Response Assistant', meta: 'NIST 800-61 containment & recovery steps', mode: 'incident-response'},
  {id: 'ai-log', label: 'Jarvis: AI Log & SIEM Analyzer', meta: 'Triage Sysmon, Windows Event & CloudTrail', mode: 'log-analysis'},
  {id: 'ai-report', label: 'Jarvis: AI Security Report Generator', meta: 'Draft executive & technical security reports', mode: 'report-generator'},
  {id: 'ai-career', label: 'Jarvis: AI Cyber Career Advisor', meta: 'Role roadmaps, certifications & interview prep', mode: 'career-advisor'},
];

export const CommandPalette: React.FC<CommandPaletteProps> = ({
  open,
  onClose,
  onNavigate,
  onOpenJarvis,
  onToggleTheme,
  onSelectTool,
  onSelectLab,
}) => {
  const [query, setQuery] = useState('');
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      window.setTimeout(() => inputRef.current?.focus(), 40);
    }
  }, [open]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && open) onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  const items = useMemo<CommandItem[]>(() => {
    const list: CommandItem[] = [
      {
        id: 'act-jarvis',
        label: 'Open Jarvis AI Security Copilot',
        meta: '15-mode cybersecurity AI assistant with voice support',
        category: 'Action',
        onSelect: () => {
          onClose();
          onOpenJarvis();
        },
      },
      {
        id: 'act-theme',
        label: 'Toggle Dark / Light Appearance',
        meta: 'Switch enterprise color scheme',
        category: 'Action',
        onSelect: () => {
          onToggleTheme();
          onClose();
        },
      },
      ...AI_MODES_QUICK.map((ai) => ({
        id: ai.id,
        label: ai.label,
        meta: ai.meta,
        category: 'AI Copilot' as const,
        onSelect: () => {
          onClose();
          onOpenJarvis(ai.prompt, ai.mode);
        },
      })),
      ...NAV_ITEMS.map((nav) => ({
        id: `nav-${nav.id}`,
        label: nav.label,
        meta: nav.meta,
        category: 'Navigation' as const,
        onSelect: () => {
          onNavigate(nav.id);
          onClose();
        },
      })),
      ...FORENSICS_DOMAINS.map((f) => ({
        id: `dfir-${f.id}`,
        label: `Forensics: ${f.title}`,
        meta: `${f.category} · ${f.keyTools.slice(0, 2).join(', ')}`,
        category: 'Forensics & Cloud' as const,
        onSelect: () => {
          onNavigate('forensics');
          onClose();
        },
      })),
      ...CLOUD_SECURITY_MODULES.map((c) => ({
        id: `cloud-${c.id}`,
        label: `Cloud: ${c.title}`,
        meta: `${c.domain} · ${c.compliance}`,
        category: 'Forensics & Cloud' as const,
        onSelect: () => {
          onNavigate('cloud');
          onClose();
        },
      })),
      ...SECURE_LANG_GUIDES.map((lang) => ({
        id: `lang-${lang.id}`,
        label: `Secure Coding: ${lang.language}`,
        meta: `${lang.sastTool} · ${lang.topRisks[0] || 'SAST & Patch Patterns'}`,
        category: 'Secure Dev' as const,
        onSelect: () => {
          onNavigate('securedev');
          onClose();
        },
      })),
      ...ENTERPRISE_INTEGRATIONS.map((intg) => ({
        id: `int-${intg.id}`,
        label: `Integration: ${intg.name}`,
        meta: `${intg.category} · ${intg.protocol}`,
        category: 'Navigation' as const,
        onSelect: () => {
          onNavigate('enterprise');
          onClose();
        },
      })),
      ...CYBER_LABS.map((lab) => ({
        id: `lab-${lab.id}`,
        label: lab.title,
        meta: `${lab.category} · ${lab.difficulty} · ${lab.xp} XP`,
        category: 'Cyber Lab' as const,
        onSelect: () => {
          onNavigate('labs');
          onSelectLab?.(lab.id);
          onClose();
        },
      })),
      ...SECURITY_TOOLS.map((tool) => ({
        id: `tool-${tool.id}`,
        label: tool.name,
        meta: `${tool.category} · ${tool.platforms.join(', ')}`,
        category: 'Security Tool' as const,
        onSelect: () => {
          onNavigate('tools');
          onSelectTool?.(tool.id);
          onClose();
        },
      })),
      ...THREAT_ADVISORIES.map((adv) => ({
        id: `adv-${adv.id}`,
        label: `${adv.cveId} — ${adv.title}`,
        meta: `${adv.severity} · CVSS ${adv.cvss} · ${adv.category}`,
        category: 'Threat Advisory' as const,
        onSelect: () => {
          onNavigate('threats');
          onClose();
        },
      })),
    ];

    const q = query.trim().toLowerCase();
    if (!q) return list.slice(0, 16);
    return list
      .filter(
        (item) =>
          item.label.toLowerCase().includes(q) ||
          item.meta.toLowerCase().includes(q) ||
          item.category.toLowerCase().includes(q),
      )
      .slice(0, 20);
  }, [query, onClose, onNavigate, onOpenJarvis, onToggleTheme, onSelectLab, onSelectTool]);

  if (!open) return null;

  const iconFor = (cat: CommandItem['category']) => {
    switch (cat) {
      case 'AI Copilot':
        return <Sparkles className="h-4 w-4 text-cyan-400" />;
      case 'Action':
        return <Bot className="h-4 w-4 text-cyan-400" />;
      case 'Cyber Lab':
        return <FlaskConical className="h-4 w-4 text-emerald-400" />;
      case 'Security Tool':
        return <Terminal className="h-4 w-4 text-violet-400" />;
      case 'Threat Advisory':
        return <ShieldAlert className="h-4 w-4 text-rose-400" />;
      case 'Forensics & Cloud':
        return <Cloud className="h-4 w-4 text-sky-400" />;
      case 'Secure Dev':
        return <Code2 className="h-4 w-4 text-amber-400" />;
      default:
        return <Globe className="h-4 w-4 text-slate-400" />;
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-[10vh]"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Global Search and AI Command Palette"
    >
      <div
        className="w-full max-w-2xl overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-[#0B1120]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-slate-200 px-4 py-3.5 dark:border-slate-800">
          <Search className="h-4 w-4 shrink-0 text-slate-400" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search SOC, Forensics, Cloud, Secure Dev, 41 Tools, 18 Labs, CVEs, or AI modes..."
            className="w-full bg-transparent text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-[58vh] overflow-y-auto p-2">
          {items.length === 0 ? (
            <div className="py-12 text-center text-sm text-slate-500 dark:text-slate-400">
              No matching modules found for &ldquo;{query}&rdquo;.{' '}
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenJarvis(query, 'general');
                }}
                className="font-semibold text-cyan-600 hover:underline dark:text-cyan-400"
              >
                Ask Jarvis AI instead
              </button>
            </div>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800/60">
              {items.map((item) => (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={item.onSelect}
                    className="flex w-full items-center justify-between gap-4 rounded-xl px-3 py-2.5 text-left transition-colors hover:bg-slate-100 dark:hover:bg-slate-800/70"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="shrink-0">{iconFor(item.category)}</span>
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium text-slate-900 dark:text-slate-100">
                          {item.label}
                        </p>
                        <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                          {item.category} · {item.meta}
                        </p>
                      </div>
                    </div>
                    <ArrowRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-slate-200 px-4 py-2.5 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
          <span className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <Wrench className="h-3.5 w-3.5" /> 41 Tools
            </span>
            <span className="inline-flex items-center gap-1">
              <BookOpen className="h-3.5 w-3.5" /> 18 Labs
            </span>
            <span className="inline-flex items-center gap-1">
              <HardDrive className="h-3.5 w-3.5" /> 11 DFIR · 12 Cloud
            </span>
          </span>
          <span className="font-mono">⌘K Search · ⌘J Jarvis · ESC Close</span>
        </div>
      </div>
    </div>
  );
};
