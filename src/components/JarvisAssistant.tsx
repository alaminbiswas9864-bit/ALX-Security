import React, {useEffect, useMemo, useRef, useState} from 'react';
import {
  Bot,
  Loader2,
  Maximize2,
  Mic,
  MicOff,
  Minimize2,
  Send,
  Sparkles,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import type {SectionId} from '../data/platformData';

interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  modeLabel?: string;
}

export interface CopilotModeOption {
  id: string;
  label: string;
  group: string;
  placeholder: string;
  prompts: string[];
}

export const JARVIS_COPILOT_MODES: CopilotModeOption[] = [
  {
    id: 'general',
    label: 'General Security Copilot',
    group: 'Core',
    placeholder: 'Ask Jarvis about OWASP, CVEs, Linux, Git, Zero Trust, or commands...',
    prompts: [
      'Explain OWASP Top 10 & mitigation priorities',
      'Show essential Linux & Git security commands',
      'Explain MITRE ATT&CK vs NIST CSF 2.0',
    ],
  },
  {
    id: 'threat-intel',
    label: 'AI Threat Intelligence Assistant',
    group: 'Intelligence',
    placeholder: 'Ask about APT TTPs, IOC triage, CISA KEV, or ransomware campaigns...',
    prompts: [
      'Summarize top CISA KEV exploitation trends & immediate edge defenses',
      'Map Volt Typhoon living-off-the-land TTPs to MITRE ATT&CK',
    ],
  },
  {
    id: 'research',
    label: 'AI Security Research Assistant',
    group: 'Intelligence',
    placeholder: 'Explore exploit primitives, defense architectures, or papers...',
    prompts: [
      'Compare eBPF runtime enforcement vs traditional kernel modules',
      'Explain modern memory-safety mitigations (PAC, MTE, Rust)',
    ],
  },
  {
    id: 'vuln-explain',
    label: 'AI Vulnerability Explanation',
    group: 'Vulnerability',
    placeholder: 'Name a vulnerability class (SSRF, IDOR, prototype pollution, XXE)...',
    prompts: [
      'Explain Server-Side Request Forgery (SSRF) root cause and egress defenses',
      'Explain Insecure Deserialization and safe serialization alternatives',
    ],
  },
  {
    id: 'cve-analyzer',
    label: 'AI CVE Analyzer',
    group: 'Vulnerability',
    placeholder: 'Enter a CVE ID or advisory summary for CVSS, EPSS, and patch triage...',
    prompts: [
      'Analyze CVE-2024-3094 (XZ Utils) supply-chain impact and detection steps',
      'Prioritize patching strategy for critical edge VPN CVEs with high EPSS',
    ],
  },
  {
    id: 'risk-assessment',
    label: 'AI Risk Assessment',
    group: 'Governance',
    placeholder: 'Describe a system or architecture for threat modeling & risk scoring...',
    prompts: [
      'Perform a STRIDE threat model for a multi-tenant SaaS REST API',
      'Assess cloud IAM privilege escalation risk and top 5 controls',
    ],
  },
  {
    id: 'code-review',
    label: 'AI Secure Code Reviewer',
    group: 'AppSec',
    placeholder: 'Paste a Python, JS/TS, Java, Go, Rust, C/C++, or SQL snippet to audit...',
    prompts: [
      'Review an Express JWT authentication middleware for common security flaws',
      'Show secure parameterized PostgreSQL query patterns in TypeScript & Python',
    ],
  },
  {
    id: 'code-vuln',
    label: 'AI Code Vulnerability Detection',
    group: 'AppSec',
    placeholder: 'Paste code to identify CWE IDs, taint flows, and patched code...',
    prompts: [
      'Detect SQLi, XSS, and SSRF anti-patterns in typical Node.js controllers',
      'Audit a Dockerfile and Kubernetes Deployment YAML for root privilege risks',
    ],
  },
  {
    id: 'malware-analysis',
    label: 'AI Malware Analysis Assistant',
    group: 'DFIR & SOC',
    placeholder: 'Describe suspicious APIs, strings, hashes, or sandbox behaviors...',
    prompts: [
      'Explain static vs dynamic malware triage workflow in an isolated sandbox',
      'Write a YARA rule to detect suspicious PowerShell encoded command launchers',
    ],
  },
  {
    id: 'log-analysis',
    label: 'AI Log Analysis',
    group: 'DFIR & SOC',
    placeholder: 'Paste Windows Event, Sysmon, Linux auth, or CloudTrail log lines...',
    prompts: [
      'Analyze Windows Event 4625 followed by 4624 and 4672 for brute-force signs',
      'Explain key AWS CloudTrail events that indicate IAM persistence',
    ],
  },
  {
    id: 'network-traffic',
    label: 'AI Network Traffic Explanation',
    group: 'DFIR & SOC',
    placeholder: 'Describe Wireshark captures, DNS anomalies, TLS JA4, or C2 beacons...',
    prompts: [
      'How do I identify DNS tunneling and low-and-slow C2 beaconing in Zeek logs?',
      'Explain TLS 1.3 handshake inspection and certificate anomalies in Wireshark',
    ],
  },
  {
    id: 'incident-response',
    label: 'AI Incident Response Assistant',
    group: 'DFIR & SOC',
    placeholder: 'Describe an active incident for NIST 800-61 containment steps...',
    prompts: [
      'Create a 30-minute containment playbook for suspected IAM key compromise',
      'Outline ransomware isolation, evidence preservation, and recovery phases',
    ],
  },
  {
    id: 'report-generator',
    label: 'AI Security Report Generator',
    group: 'Governance',
    placeholder: 'Provide findings or incident facts to draft an executive/technical report...',
    prompts: [
      'Draft an executive summary for a Q4 Web & API penetration test (1 Critical, 3 High)',
      'Generate a post-incident review template aligned to NIST SP 800-61',
    ],
  },
  {
    id: 'phishing-analyzer',
    label: 'AI Phishing Email Analyzer',
    group: 'DFIR & SOC',
    placeholder: 'Paste email headers (SPF/DKIM/DMARC), subject, or body indicators...',
    prompts: [
      'Explain how to analyze SPF, DKIM, DMARC, and Reply-To mismatch in email headers',
      'Identify AiTM reverse-proxy phishing indicators targeting enterprise SSO',
    ],
  },
  {
    id: 'learning-tutor',
    label: 'AI Security Learning Tutor',
    group: 'Academy',
    placeholder: 'Ask to learn any concept step-by-step or request a practice quiz...',
    prompts: [
      'Teach me Kerberos authentication and Kerberoasting defense step by step',
      'Quiz me on 3 Kubernetes security hardening scenarios',
    ],
  },
  {
    id: 'career-advisor',
    label: 'AI Cyber Career Advisor',
    group: 'Academy',
    placeholder: 'Ask about roles, certifications, TryHackMe/HTB paths, or interviews...',
    prompts: [
      'Build a 6-month roadmap from IT Support to Tier-1 SOC Analyst',
      'Compare Security+, BTL1, CySA+, and AWS Security Specialty for cloud defense',
    ],
  },
];

interface JarvisAssistantProps {
  open: boolean;
  activeSection: SectionId;
  queuedPrompt: string | null;
  queuedMode?: string | null;
  onConsumeQueuedPrompt: () => void;
  onClose: () => void;
  onNavigate: (section: SectionId) => void;
  onToggleTheme: () => void;
}

const NAV_KEYWORDS: Array<{keywords: string[]; target: SectionId; label: string}> = [
  {keywords: ['open labs', 'go to labs', 'cyber labs'], target: 'labs', label: 'Interactive Cyber Labs'},
  {keywords: ['open tools', 'tool library', 'tool encyclopedia'], target: 'tools', label: 'Security Tool Encyclopedia'},
  {keywords: ['open utilities', 'password generator', 'subnet calculator', 'jwt decoder'], target: 'utilities', label: 'Online Security Utilities'},
  {keywords: ['open dashboard', 'soc dashboard', 'open soc'], target: 'dashboard', label: 'SOC 2.0 Operations Center'},
  {keywords: ['open threats', 'threat intelligence', 'cisa kev', 'cvss calculator'], target: 'threats', label: 'Threat Intelligence Center'},
  {keywords: ['open forensics', 'digital forensics', 'memory forensics'], target: 'forensics', label: 'Digital Forensics Center'},
  {keywords: ['open cloud', 'cloud security', 'kubernetes security'], target: 'cloud', label: 'Cloud Security Center'},
  {keywords: ['open secure dev', 'secure coding', 'sbom'], target: 'securedev', label: 'Secure Development Center'},
  {keywords: ['open network lab', 'network security lab', 'osi model'], target: 'netlab', label: 'Network Security Lab'},
  {keywords: ['open news', 'cyber news'], target: 'news', label: 'Cyber News Center'},
  {keywords: ['open enterprise', 'rbac', 'integrations'], target: 'enterprise', label: 'Enterprise Governance & Integrations'},
  {keywords: ['open research', 'research center'], target: 'research', label: 'Research Center'},
  {keywords: ['open academy', 'certifications', 'roadmap'], target: 'academy', label: 'Cyber Academy 2.0'},
  {keywords: ['open profile', 'my notes', 'bookmarks', 'workspace'], target: 'profile', label: 'Personal Security Workspace'},
];

export const JarvisAssistant: React.FC<JarvisAssistantProps> = ({
  open,
  activeSection,
  queuedPrompt,
  queuedMode,
  onConsumeQueuedPrompt,
  onClose,
  onNavigate,
  onToggleTheme,
}) => {
  const [selectedMode, setSelectedMode] = useState<string>('general');
  const [expanded, setExpanded] = useState<boolean>(false);
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      modeLabel: 'General Security Copilot',
      text: 'Hello, I am Jarvis — your ALX Security AI Copilot. Switch between 15 specialized security modes above (CVE Analyzer, Secure Code Reviewer, Log & Phishing Analyzer, Incident Response, Report Generator, Tutor, Career Advisor) or type commands like "generate password", "generate uuid", or "open forensics".',
    },
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [voiceEnabled, setVoiceEnabled] = useState(false);
  const [listening, setListening] = useState(false);
  const endRef = useRef<HTMLDivElement | null>(null);
  const recognitionRef = useRef<unknown>(null);

  const activeModeMeta = useMemo(
    () => JARVIS_COPILOT_MODES.find((m) => m.id === selectedMode) || JARVIS_COPILOT_MODES[0],
    [selectedMode],
  );

  useEffect(() => {
    endRef.current?.scrollIntoView({behavior: 'smooth'});
  }, [messages, loading]);

  const speakText = (text: string) => {
    if (!voiceEnabled || typeof window === 'undefined' || !('speechSynthesis' in window)) return;
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(text.replace(/[#`*]/g, '').slice(0, 420));
    utterance.rate = 1.04;
    window.speechSynthesis.speak(utterance);
  };

  const sendMessage = async (rawText: string, overrideMode?: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || loading) return;

    const effectiveMode = overrideMode || selectedMode;
    const modeObj =
      JARVIS_COPILOT_MODES.find((m) => m.id === effectiveMode) || JARVIS_COPILOT_MODES[0];

    const userMsg: ChatMessage = {
      id: crypto.randomUUID(),
      role: 'user',
      text: trimmed,
      modeLabel: modeObj.label,
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');

    const lower = trimmed.toLowerCase();

    // Instant client-side utilities & platform navigation shortcuts
    if (lower.includes('toggle dark mode') || lower.includes('switch theme')) {
      onToggleTheme();
      const reply = 'Theme appearance switched. Let me know if you need anything else.';
      setMessages((prev) => [
        ...prev,
        {id: crypto.randomUUID(), role: 'assistant', text: reply, modeLabel: modeObj.label},
      ]);
      speakText(reply);
      return;
    }

    if (lower === 'generate password' || lower.includes('generate a strong password')) {
      const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-';
      const arr = new Uint32Array(22);
      crypto.getRandomValues(arr);
      const pwd = Array.from(arr, (n) => chars[n % chars.length]).join('');
      const reply = `Generated CSPRNG 22-character secret:\n\n\`${pwd}\`\n\nYou can also customize length and check entropy in Online Security Utilities.`;
      setMessages((prev) => [
        ...prev,
        {id: crypto.randomUUID(), role: 'assistant', text: reply, modeLabel: modeObj.label},
      ]);
      speakText('Generated a new twenty-two character cryptographic password.');
      return;
    }

    if (lower === 'generate uuid') {
      const id = crypto.randomUUID();
      const reply = `Generated cryptographic UUID v4:\n\n\`${id}\``;
      setMessages((prev) => [
        ...prev,
        {id: crypto.randomUUID(), role: 'assistant', text: reply, modeLabel: modeObj.label},
      ]);
      return;
    }

    const navMatch = NAV_KEYWORDS.find((n) => n.keywords.some((k) => lower.includes(k)));
    if (navMatch && lower.length < 48) {
      onNavigate(navMatch.target);
      const reply = `Navigated to **${navMatch.label}**. Ask me any technical question about what you are reviewing.`;
      setMessages((prev) => [
        ...prev,
        {id: crypto.randomUUID(), role: 'assistant', text: reply, modeLabel: modeObj.label},
      ]);
      speakText(`Opening ${navMatch.label}.`);
      return;
    }

    // Call real server-side Gemini API (/api/jarvis) with specialist mode
    setLoading(true);
    try {
      const res = await fetch('/api/jarvis', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          message: trimmed,
          activeSection,
          mode: effectiveMode,
          history: messages.slice(-6).map((m) => ({role: m.role, text: m.text})),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Jarvis could not process your request.');
      }
      const reply = String(data.reply || 'No response received.');
      setMessages((prev) => [
        ...prev,
        {id: crypto.randomUUID(), role: 'assistant', text: reply, modeLabel: modeObj.label},
      ]);
      speakText(reply);
    } catch (err: unknown) {
      const errText =
        err instanceof Error ? err.message : 'Unable to reach Jarvis AI right now.';
      setMessages((prev) => [
        ...prev,
        {
          id: crypto.randomUUID(),
          role: 'assistant',
          text: `Connection notice: ${errText}`,
          modeLabel: modeObj.label,
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (open && (queuedPrompt || queuedMode)) {
      const nextMode =
        queuedMode && JARVIS_COPILOT_MODES.some((m) => m.id === queuedMode)
          ? queuedMode
          : selectedMode;
      if (queuedMode && nextMode !== selectedMode) {
        setSelectedMode(nextMode);
      }
      const prompt = queuedPrompt;
      onConsumeQueuedPrompt();
      if (prompt) {
        sendMessage(prompt, nextMode);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, queuedPrompt, queuedMode]);

  const toggleVoiceInput = () => {
    const SpeechRec =
      (
        window as unknown as {
          SpeechRecognition?: new () => unknown;
          webkitSpeechRecognition?: new () => unknown;
        }
      ).SpeechRecognition ||
      (window as unknown as {webkitSpeechRecognition?: new () => unknown})
        .webkitSpeechRecognition;
    if (!SpeechRec) {
      setMessages((prev) => [
        ...prev,
        {
          id: crypto.randomUUID(),
          role: 'assistant',
          text: 'Voice recognition is not supported in this browser. Type your query directly below.',
        },
      ]);
      return;
    }

    if (listening && recognitionRef.current) {
      (recognitionRef.current as {stop: () => void}).stop();
      setListening(false);
      return;
    }

    const rec = new SpeechRec() as {
      lang: string;
      interimResults: boolean;
      onresult: (e: {results: ArrayLike<ArrayLike<{transcript: string}>>}) => void;
      onend: () => void;
      onerror: () => void;
      start: () => void;
    };
    rec.lang = 'en-US';
    rec.interimResults = false;
    rec.onresult = (event) => {
      const transcript = event.results[0]?.[0]?.transcript;
      if (transcript) sendMessage(transcript);
    };
    rec.onend = () => setListening(false);
    rec.onerror = () => setListening(false);
    recognitionRef.current = rec;
    setListening(true);
    rec.start();
  };

  if (!open) return null;

  return (
    <aside
      aria-label="Jarvis AI Cybersecurity Copilot"
      className={`fixed right-4 bottom-4 z-50 flex flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl transition-all dark:border-slate-800 dark:bg-[#0B1120] ${
        expanded
          ? 'h-[min(780px,90vh)] w-[min(680px,calc(100vw-2rem))]'
          : 'h-[min(660px,84vh)] w-[min(460px,calc(100vw-2rem))]'
      }`}
    >
      {/* Header */}
      <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-600 dark:text-cyan-400">
            <Bot className="h-4 w-4" />
          </div>
          <div>
            <p className="font-display text-sm font-semibold text-slate-900 dark:text-white">
              Jarvis AI Copilot
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              15-Mode Cybersecurity Assistant
            </p>
          </div>
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setExpanded((e) => !e)}
            aria-label={expanded ? 'Compact copilot window' : 'Expand copilot window'}
            className="rounded-lg p-2 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            {expanded ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
          </button>
          <button
            type="button"
            onClick={() => {
              if (voiceEnabled && 'speechSynthesis' in window) window.speechSynthesis.cancel();
              setVoiceEnabled((v) => !v);
            }}
            aria-label={voiceEnabled ? 'Mute voice response' : 'Enable voice response'}
            className={`rounded-lg p-2 transition-colors ${
              voiceEnabled
                ? 'bg-cyan-500/15 text-cyan-600 dark:text-cyan-400'
                : 'text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            {voiceEnabled ? <Volume2 className="h-4 w-4" /> : <VolumeX className="h-4 w-4" />}
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Jarvis AI"
            className="rounded-lg p-2 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Specialist Copilot Mode Selector */}
      <div className="border-b border-slate-200 bg-slate-50/70 px-4 py-2.5 dark:border-slate-800 dark:bg-slate-950/60">
        <div className="flex items-center gap-2">
          <Sparkles className="h-3.5 w-3.5 shrink-0 text-cyan-500" />
          <label htmlFor="jarvis-mode-select" className="sr-only">
            Select AI Cybersecurity Specialist Mode
          </label>
          <select
            id="jarvis-mode-select"
            value={selectedMode}
            onChange={(e) => setSelectedMode(e.target.value)}
            className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-100"
          >
            {JARVIS_COPILOT_MODES.map((m) => (
              <option key={m.id} value={m.id}>
                [{m.group}] {m.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Messages */}
      <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4 text-sm">
        {messages.map((m) => (
          <div
            key={m.id}
            className={`flex flex-col ${m.role === 'user' ? 'items-end' : 'items-start'}`}
          >
            {m.modeLabel && (
              <span className="mb-1 text-[10px] font-medium text-slate-400 dark:text-slate-500">
                {m.modeLabel}
              </span>
            )}
            <div
              className={`max-w-[90%] whitespace-pre-wrap rounded-2xl px-4 py-3 leading-relaxed ${
                m.role === 'user'
                  ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                  : 'border border-slate-200 bg-slate-50 text-slate-800 dark:border-slate-800 dark:bg-slate-900/80 dark:text-slate-200'
              }`}
            >
              {m.text}
            </div>
          </div>
        ))}
        {loading && (
          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-cyan-400" />
            Jarvis ({activeModeMeta.label}) is analyzing...
          </div>
        )}
        <div ref={endRef} />
      </div>

      {/* Mode-Specific Quick Prompts */}
      <div className="flex items-center gap-1.5 overflow-x-auto border-t border-slate-100 px-4 py-2 dark:border-slate-800/80">
        {activeModeMeta.prompts.map((qp) => (
          <button
            key={qp}
            type="button"
            onClick={() => sendMessage(qp)}
            className="rounded-lg border border-slate-200 px-2.5 py-1 text-[11px] font-medium text-slate-600 hover:border-cyan-500/50 hover:text-cyan-600 whitespace-nowrap shrink-0 dark:border-slate-800 dark:text-slate-400 dark:hover:text-cyan-300"
          >
            {qp}
          </button>
        ))}
      </div>

      {/* Input Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          sendMessage(input);
        }}
        className="flex items-end gap-2 border-t border-slate-200 p-3 dark:border-slate-800"
      >
        <button
          type="button"
          onClick={toggleVoiceInput}
          aria-label={listening ? 'Stop voice recognition' : 'Start voice recognition'}
          className={`rounded-xl p-2.5 transition-colors ${
            listening
              ? 'bg-rose-500/15 text-rose-500'
              : 'text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
          }`}
        >
          {listening ? <MicOff className="h-4 w-4" /> : <Mic className="h-4 w-4" />}
        </button>
        <textarea
          rows={expanded ? 3 : 1}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              sendMessage(input);
            }
          }}
          placeholder={activeModeMeta.placeholder}
          className="max-h-32 flex-1 resize-none bg-transparent py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100"
        />
        <button
          type="submit"
          disabled={!input.trim() || loading}
          aria-label="Send message"
          className="rounded-xl bg-slate-900 p-2.5 text-white transition-colors hover:bg-slate-800 disabled:opacity-40 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
        >
          <Send className="h-4 w-4" />
        </button>
      </form>
    </aside>
  );
};
