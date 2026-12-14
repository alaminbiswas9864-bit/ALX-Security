import 'dotenv/config';
import {GoogleGenAI} from '@google/genai';
import dns from 'dns/promises';
import express from 'express';
import http from 'http';
import net from 'net';
import path from 'path';
import tls from 'tls';
import {fileURLToPath} from 'url';
import {
  createAssessmentRequest,
  createSocCase,
  createUserNote,
  createWorkspaceTask,
  deleteSocCase,
  deleteUserNote,
  deleteWorkspaceTask,
  getOrCreateUser,
  getUserAuditLogs,
  getUserProfileBundle,
  listSocCases,
  listWorkspaceTasks,
  recordAuditLog,
  recordLabCompletion,
  toggleUserBookmark,
  toggleWorkspaceTask,
  updateSocCaseStatus,
} from './src/db/queries.ts';
import {type AuthRequest, requireAuth} from './src/middleware/auth.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: {
    headers: {
      'User-Agent': 'aistudio-build',
    },
  },
});

const app = express();
app.use(express.json({limit: '1mb'}));

// Strict hostname validation to prevent SSRF against internal/private targets
function sanitizePublicHostname(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0];
  if (!cleaned || cleaned.length > 253) return null;
  if (
    cleaned === 'localhost' ||
    cleaned.endsWith('.local') ||
    cleaned.endsWith('.internal') ||
    cleaned.endsWith('.localhost')
  ) {
    return null;
  }
  const hostnameRegex = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  if (!hostnameRegex.test(cleaned)) return null;
  return cleaned;
}

function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true;
    return false;
  }
  const lower = ip.toLowerCase();
  return (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80')
  );
}

// Health check
app.get('/api/health', (_req, res) => {
  res.json({status: 'ok', service: 'ALX Security API'});
});

const JARVIS_MODE_INSTRUCTIONS: Record<string, string> = {
  general:
    'General enterprise cybersecurity copilot covering defensive architecture, OWASP, MITRE ATT&CK, NIST CSF 2.0, commands, and platform guidance.',
  'threat-intel':
    'Threat Intelligence Analyst mode: analyze threat actors, TTPs, IOCs, diamond model attribution, CISA KEV urgency, and actionable detection recommendations.',
  research:
    'Security Research Assistant mode: explain protocol internals, vulnerability mechanics, defense-in-depth patterns, and academic/industry security standards.',
  'vuln-explain':
    'Vulnerability Explanation mode: break down root cause, preconditions, business impact, detection indicators, and hardened remediation.',
  'cve-analyzer':
    'CVE Analyzer mode: summarize CVE impact, CWE mapping, CVSS v3.1 vector implications, EPSS likelihood context, compensating controls, and patch validation steps.',
  'risk-assessment':
    'Risk Assessment Copilot mode: evaluate likelihood, impact, blast radius, NIST CSF / ISO 27001 control alignment, and prioritized remediation roadmap.',
  'code-review':
    'Secure Code Reviewer mode: inspect submitted code for input validation, auth/authz flaws, injection sinks, cryptographic weaknesses, and supply corrected secure code.',
  'code-vuln':
    'Code Vulnerability Detection mode: act as an interactive SAST assistant identifying concrete CWE classes, line-level findings, severity, and patched code snippets.',
  'malware-analysis':
    'Defensive Malware Analysis Assistant mode: interpret static indicators, YARA signatures, behavioral sandbox artifacts, and containment procedures (never write malware).',
  'log-analysis':
    'SOC Log Analysis mode: parse authentication, web, cloud, Windows Event, or Linux syslog excerpts to identify anomalies, timeline reconstruction, and Sigma/KQL hunting queries.',
  'network-traffic':
    'Network Traffic & Packet Explanation mode: explain TCP/IP, DNS, HTTP, TLS handshake anomalies, firewall logs, Zeek/Suricata alerts, and Wireshark display filters.',
  'incident-response':
    'Incident Response Assistant mode: follow NIST SP 800-61 phases (Preparation, Detection, Containment, Eradication, Recovery, Lessons Learned) with clear runbook steps.',
  'report-generator':
    'Security Report Generator mode: draft clean, executive-ready vulnerability, incident, or assessment reports with Executive Summary, Findings Table, Risk Rating, and Remediation Plan.',
  'phishing-analyzer':
    'Phishing Email Analyzer mode: inspect email headers (SPF/DKIM/DMARC), urgency lures, suspicious domains, attachment indicators, and provide a verdict + containment steps.',
  'learning-tutor':
    'Cybersecurity Learning Tutor mode: teach concepts step-by-step with analogies, verification questions, and hands-on lab practice suggestions.',
  'career-advisor':
    'Cyber Career Advisor mode: build tailored roadmaps across SOC, Cloud Security, AppSec, Forensics, Threat Hunting, TryHackMe/HTB labs, and certifications.',
};

// Jarvis AI Cybersecurity Copilot (Gemini 4 Hydrogen — 15 specialized defensive modes)
app.post('/api/jarvis', async (req, res) => {
  try {
    const {message, history, activeSection, mode} = req.body as {
      message?: string;
      history?: Array<{role: string; text: string}>;
      activeSection?: string;
      mode?: string;
    };

    if (!message || typeof message !== 'string' || message.trim().length === 0) {
      res.status(400).json({error: 'Message is required.'});
      return;
    }

    if (message.length > 8000) {
      res.status(400).json({error: 'Message exceeds 8,000 character limit.'});
      return;
    }

    const activeMode =
      mode && Object.prototype.hasOwnProperty.call(JARVIS_MODE_INSTRUCTIONS, mode)
        ? mode
        : 'general';
    const modeDirective = JARVIS_MODE_INSTRUCTIONS[activeMode];

    const systemInstruction = `You are Jarvis, the enterprise AI Cybersecurity Copilot built into the ALX Security platform.
Active Specialist Mode: ${activeMode}
Mode Focus: ${modeDirective}
Core Guidelines:
- Provide accurate, deeply technical, ethical, and defensive cybersecurity guidance.
- Emphasize authorized testing, responsible disclosure, defense-in-depth, and educational clarity. Never assist with unauthorized exploitation, malware creation, or attacking targets without explicit authorization.
- Keep responses concise, structured, and actionable using clean Markdown headings, bullet lists, and code blocks for defensive commands, Sigma/YARA rules, or secure code fixes.
- The user is currently viewing the "${activeSection || 'home'}" section of ALX Security.`;

    const recentContext = Array.isArray(history)
      ? history
          .slice(-6)
          .map((item) => `${item.role === 'user' ? 'User' : 'Jarvis'}: ${String(item.text).slice(0, 700)}`)
          .join('\n')
      : '';

    const fullPrompt = recentContext
      ? `Conversation context:\n${recentContext}\n\nUser request:\n${message.trim()}`
      : message.trim();

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: fullPrompt,
      config: {
        systemInstruction,
      },
    });

    const reply =
      response.text?.trim() ||
      'I could not generate a response for that query. Please rephrase your question.';
    res.json({reply, mode: activeMode});
  } catch (error: unknown) {
    console.error('Jarvis AI error:', error);
    const errMessage =
      error instanceof Error ? error.message : 'Unable to reach Jarvis AI right now.';
    res.status(500).json({error: errMessage});
  }
});

// Safe live DNS inspection utility
app.post('/api/network/dns', async (req, res) => {
  try {
    const hostname = sanitizePublicHostname(String(req.body?.domain ?? ''));
    if (!hostname) {
      res.status(400).json({error: 'Enter a valid public domain name (e.g. cloudflare.com).'});
      return;
    }

    const [a, aaaa, mx, txt, ns] = await Promise.allSettled([
      dns.resolve4(hostname),
      dns.resolve6(hostname),
      dns.resolveMx(hostname),
      dns.resolveTxt(hostname),
      dns.resolveNs(hostname),
    ]);

    res.json({
      domain: hostname,
      records: {
        A: a.status === 'fulfilled' ? a.value : [],
        AAAA: aaaa.status === 'fulfilled' ? aaaa.value : [],
        MX:
          mx.status === 'fulfilled'
            ? mx.value.map((m) => `${m.priority} ${m.exchange}`)
            : [],
        TXT: txt.status === 'fulfilled' ? txt.value.map((t) => t.join('')) : [],
        NS: ns.status === 'fulfilled' ? ns.value : [],
      },
    });
  } catch (error) {
    console.error('DNS lookup failed:', error);
    res.status(500).json({error: 'DNS resolution failed for that domain.'});
  }
});

// Safe live TLS/SSL Certificate Inspector
app.post('/api/network/ssl', async (req, res) => {
  try {
    const hostname = sanitizePublicHostname(String(req.body?.domain ?? ''));
    if (!hostname) {
      res.status(400).json({error: 'Enter a valid public domain name (e.g. github.com).'});
      return;
    }

    const addresses = await dns.resolve4(hostname).catch(() => [] as string[]);
    if (addresses.length === 0 || addresses.some(isPrivateIp)) {
      res.status(400).json({error: 'Domain does not resolve to an inspectable public address.'});
      return;
    }

    const certInfo = await new Promise<Record<string, unknown>>((resolve, reject) => {
      const socket = tls.connect(
        {
          host: hostname,
          port: 443,
          servername: hostname,
          rejectUnauthorized: false,
          timeout: 6000,
        },
        () => {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          const authorized = socket.authorized;
          socket.end();
          resolve({
            hostname,
            authorized,
            protocol,
            cipher: cipher?.name ?? 'Unknown',
            subject: cert.subject ?? {},
            issuer: cert.issuer ?? {},
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            fingerprint256: cert.fingerprint256,
            serialNumber: cert.serialNumber,
            subjectAltName: cert.subjectaltname ?? '',
          });
        },
      );
      socket.on('timeout', () => {
        socket.destroy();
        reject(new Error('TLS handshake timed out.'));
      });
      socket.on('error', (err) => {
        socket.destroy();
        reject(err);
      });
    });

    res.json(certInfo);
  } catch (error) {
    console.error('SSL check failed:', error);
    res.status(500).json({error: 'Could not retrieve TLS certificate for that host.'});
  }
});

// Safe live HTTP Header & Status Checker
app.post('/api/network/http-status', async (req, res) => {
  try {
    const hostname = sanitizePublicHostname(String(req.body?.domain ?? ''));
    if (!hostname) {
      res.status(400).json({error: 'Enter a valid public domain name (e.g. stripe.com).'});
      return;
    }

    const addresses = await dns.resolve4(hostname).catch(() => [] as string[]);
    if (addresses.length === 0 || addresses.some(isPrivateIp)) {
      res.status(400).json({error: 'Domain does not resolve to an inspectable public address.'});
      return;
    }

    const start = Date.now();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);
    const response = await fetch(`https://${hostname}`, {
      method: 'HEAD',
      redirect: 'manual',
      signal: controller.signal,
    });
    clearTimeout(timeout);
    const latencyMs = Date.now() - start;

    const securityHeaders = [
      'strict-transport-security',
      'content-security-policy',
      'x-frame-options',
      'x-content-type-options',
      'referrer-policy',
      'permissions-policy',
    ].map((header) => ({
      header,
      value: response.headers.get(header) || null,
      present: response.headers.has(header),
    }));

    res.json({
      url: `https://${hostname}`,
      status: response.status,
      statusText: response.statusText,
      latencyMs,
      server: response.headers.get('server') || 'Hidden',
      securityHeaders,
    });
  } catch (error) {
    console.error('HTTP status check failed:', error);
    res.status(500).json({error: 'HTTP probe failed or timed out for that host.'});
  }
});

// Protected user profile & Cloud SQL persistence routes
app.get('/api/profile', requireAuth, async (req: AuthRequest, res) => {
  try {
    const uid = req.user!.uid;
    const email = req.user!.email ?? '';
    const name = typeof req.user!.name === 'string' ? req.user!.name : undefined;
    const picture = typeof req.user!.picture === 'string' ? req.user!.picture : null;

    await getOrCreateUser(uid, email, name, picture);
    const bundle = await getUserProfileBundle(uid);
    res.json(bundle);
  } catch (error: unknown) {
    console.error('Failed to fetch profile:', error);
    const message = error instanceof Error ? error.message : 'Failed to fetch profile';
    res.status(500).json({error: message});
  }
});

app.post('/api/labs/complete', requireAuth, async (req: AuthRequest, res) => {
  try {
    const {labId, xpReward} = req.body as {labId?: string; xpReward?: number};
    if (!labId || typeof labId !== 'string' || labId.length > 100) {
      res.status(400).json({error: 'Valid labId is required.'});
      return;
    }
    const safeXp = Math.min(Math.max(Number(xpReward) || 100, 50), 1000);
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const result = await recordLabCompletion(user.id, labId, safeXp);
    res.json(result);
  } catch (error: unknown) {
    console.error('Lab completion error:', error);
    const message = error instanceof Error ? error.message : 'Failed to record lab completion';
    res.status(500).json({error: message});
  }
});

app.post('/api/bookmarks/toggle', requireAuth, async (req: AuthRequest, res) => {
  try {
    const {itemType, itemId, title} = req.body as {
      itemType?: string;
      itemId?: string;
      title?: string;
    };
    if (!itemType || !itemId || !title) {
      res.status(400).json({error: 'itemType, itemId, and title are required.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const result = await toggleUserBookmark(
      user.id,
      String(itemType).slice(0, 40),
      String(itemId).slice(0, 120),
      String(title).slice(0, 200),
    );
    res.json(result);
  } catch (error: unknown) {
    console.error('Bookmark toggle error:', error);
    const message = error instanceof Error ? error.message : 'Failed to toggle bookmark';
    res.status(500).json({error: message});
  }
});

app.post('/api/notes', requireAuth, async (req: AuthRequest, res) => {
  try {
    const {title, content, category, encrypted} = req.body as {
      title?: string;
      content?: string;
      category?: string;
      encrypted?: boolean;
    };
    if (!title?.trim() || !content?.trim()) {
      res.status(400).json({error: 'Title and content are required.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const note = await createUserNote(
      user.id,
      title.trim().slice(0, 160),
      content.trim().slice(0, 12000),
      (category?.trim() || 'Research').slice(0, 60),
      Boolean(encrypted),
    );
    res.status(201).json({note});
  } catch (error: unknown) {
    console.error('Note creation error:', error);
    const message = error instanceof Error ? error.message : 'Failed to create note';
    res.status(500).json({error: message});
  }
});

app.delete('/api/notes/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const noteId = Number(req.params.id);
    if (!Number.isInteger(noteId) || noteId <= 0) {
      res.status(400).json({error: 'Invalid note ID.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const deleted = await deleteUserNote(user.id, noteId);
    res.json({deleted});
  } catch (error: unknown) {
    console.error('Note deletion error:', error);
    const message = error instanceof Error ? error.message : 'Failed to delete note';
    res.status(500).json({error: message});
  }
});

// SOC Case Management endpoints
const ALLOWED_SEVERITIES = new Set(['Critical', 'High', 'Medium', 'Low']);
const ALLOWED_CASE_STATUSES = new Set(['Open', 'Investigating', 'Contained', 'Resolved']);

app.get('/api/soc/cases', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const cases = await listSocCases(user.id);
    res.json({cases});
  } catch (error: unknown) {
    console.error('SOC cases fetch error:', error);
    res.status(500).json({error: 'Failed to load SOC cases.'});
  }
});

app.post('/api/soc/cases', requireAuth, async (req: AuthRequest, res) => {
  try {
    const {title, severity, status, assignee, iocSummary, mitreTactic, notes} = req.body as {
      title?: string;
      severity?: string;
      status?: string;
      assignee?: string;
      iocSummary?: string;
      mitreTactic?: string;
      notes?: string;
    };
    if (!title?.trim()) {
      res.status(400).json({error: 'Case title is required.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const created = await createSocCase(user.id, {
      title: title.trim().slice(0, 180),
      severity: severity && ALLOWED_SEVERITIES.has(severity) ? severity : 'High',
      status: status && ALLOWED_CASE_STATUSES.has(status) ? status : 'Investigating',
      assignee: (assignee?.trim() || 'SOC Tier 2').slice(0, 80),
      iocSummary: (iocSummary?.trim() || '').slice(0, 500),
      mitreTactic: (mitreTactic?.trim() || 'Initial Access').slice(0, 80),
      notes: (notes?.trim() || '').slice(0, 2000),
    });
    res.status(201).json({caseItem: created});
  } catch (error: unknown) {
    console.error('SOC case create error:', error);
    res.status(500).json({error: 'Failed to create SOC case.'});
  }
});

app.patch('/api/soc/cases/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caseId = Number(req.params.id);
    const status = String(req.body?.status ?? '');
    if (!Number.isInteger(caseId) || caseId <= 0 || !ALLOWED_CASE_STATUSES.has(status)) {
      res.status(400).json({error: 'Valid case ID and status are required.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const updated = await updateSocCaseStatus(user.id, caseId, status);
    if (!updated) {
      res.status(404).json({error: 'Case not found.'});
      return;
    }
    res.json({caseItem: updated});
  } catch (error: unknown) {
    console.error('SOC case update error:', error);
    res.status(500).json({error: 'Failed to update SOC case.'});
  }
});

app.delete('/api/soc/cases/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const caseId = Number(req.params.id);
    if (!Number.isInteger(caseId) || caseId <= 0) {
      res.status(400).json({error: 'Invalid case ID.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const deleted = await deleteSocCase(user.id, caseId);
    res.json({deleted});
  } catch (error: unknown) {
    console.error('SOC case delete error:', error);
    res.status(500).json({error: 'Failed to delete SOC case.'});
  }
});

// Workspace Task & Study Planner endpoints
app.get('/api/workspace/tasks', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const tasks = await listWorkspaceTasks(user.id);
    res.json({tasks});
  } catch (error: unknown) {
    console.error('Workspace tasks fetch error:', error);
    res.status(500).json({error: 'Failed to load workspace tasks.'});
  }
});

app.post('/api/workspace/tasks', requireAuth, async (req: AuthRequest, res) => {
  try {
    const {title, category, dueDate, priority} = req.body as {
      title?: string;
      category?: string;
      dueDate?: string;
      priority?: string;
    };
    if (!title?.trim()) {
      res.status(400).json({error: 'Task title is required.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const task = await createWorkspaceTask(user.id, {
      title: title.trim().slice(0, 180),
      category: (category?.trim() || 'Study Plan').slice(0, 60),
      dueDate: (dueDate?.trim() || '').slice(0, 40),
      priority: priority && ALLOWED_SEVERITIES.has(priority) ? priority : 'Medium',
    });
    res.status(201).json({task});
  } catch (error: unknown) {
    console.error('Workspace task create error:', error);
    res.status(500).json({error: 'Failed to create workspace task.'});
  }
});

app.patch('/api/workspace/tasks/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const taskId = Number(req.params.id);
    if (!Number.isInteger(taskId) || taskId <= 0) {
      res.status(400).json({error: 'Invalid task ID.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const task = await toggleWorkspaceTask(user.id, taskId, Boolean(req.body?.completed));
    res.json({task});
  } catch (error: unknown) {
    console.error('Workspace task update error:', error);
    res.status(500).json({error: 'Failed to update task.'});
  }
});

app.delete('/api/workspace/tasks/:id', requireAuth, async (req: AuthRequest, res) => {
  try {
    const taskId = Number(req.params.id);
    if (!Number.isInteger(taskId) || taskId <= 0) {
      res.status(400).json({error: 'Invalid task ID.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const deleted = await deleteWorkspaceTask(user.id, taskId);
    res.json({deleted});
  } catch (error: unknown) {
    console.error('Workspace task delete error:', error);
    res.status(500).json({error: 'Failed to delete task.'});
  }
});

// Enterprise Audit Logs
app.get('/api/enterprise/audit', requireAuth, async (req: AuthRequest, res) => {
  try {
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const logs = await getUserAuditLogs(user.id);
    res.json({logs});
  } catch (error: unknown) {
    console.error('Audit logs fetch error:', error);
    res.status(500).json({error: 'Failed to load audit logs.'});
  }
});

app.post('/api/enterprise/audit', requireAuth, async (req: AuthRequest, res) => {
  try {
    const {action, target, outcome} = req.body as {
      action?: string;
      target?: string;
      outcome?: string;
    };
    if (!action?.trim() || !target?.trim()) {
      res.status(400).json({error: 'Action and target are required.'});
      return;
    }
    const user = await getOrCreateUser(
      req.user!.uid,
      req.user!.email ?? '',
      typeof req.user!.name === 'string' ? req.user!.name : undefined,
      typeof req.user!.picture === 'string' ? req.user!.picture : null,
    );
    const entry = await recordAuditLog(
      user.id,
      action.trim().slice(0, 64),
      target.trim().slice(0, 140),
      (outcome?.trim() || 'Allowed').slice(0, 40),
    );
    res.status(201).json({entry});
  } catch (error: unknown) {
    console.error('Audit log creation error:', error);
    res.status(500).json({error: 'Failed to log audit event.'});
  }
});

// Enterprise Security Assessment Request
app.post('/api/assessments', async (req, res) => {
  try {
    const {name, email, organization, serviceType, scope} = req.body as {
      name?: string;
      email?: string;
      organization?: string;
      serviceType?: string;
      scope?: string;
    };
    if (!name?.trim() || !email?.trim() || !organization?.trim() || !scope?.trim()) {
      res.status(400).json({error: 'Name, email, organization, and scope are required.'});
      return;
    }
    const created = await createAssessmentRequest({
      name: name.trim().slice(0, 120),
      email: email.trim().slice(0, 160),
      organization: organization.trim().slice(0, 160),
      serviceType: (serviceType?.trim() || 'Enterprise Security Assessment').slice(0, 100),
      scope: scope.trim().slice(0, 2000),
    });
    res.status(201).json({assessment: created});
  } catch (error: unknown) {
    console.error('Assessment request error:', error);
    const message = error instanceof Error ? error.message : 'Failed to submit request';
    res.status(500).json({error: message});
  }
});

const PORT = 3000;

async function startServer() {
  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV !== 'production') {
    const {createServer: createViteServer} = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true',
        ws: {server: httpServer},
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`ALX Security platform listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
