export type SectionId =
  | 'home'
  | 'services'
  | 'dashboard'
  | 'labs'
  | 'tools'
  | 'utilities'
  | 'research'
  | 'threats'
  | 'knowledge'
  | 'forensics'
  | 'cloud'
  | 'securedev'
  | 'netlab'
  | 'news'
  | 'academy'
  | 'projects'
  | 'blog'
  | 'enterprise'
  | 'profile'
  | 'contact';

export const ASSETS = {
  socCommand: '/src/assets/images/soc_command_center_1797236008745.jpg',
  zeroTrust: '/src/assets/images/research_zero_trust_1797236009885.jpg',
  cyberLab: '/src/assets/images/cyber_lab_network_1797236010483.jpg',
  threatIntel: '/src/assets/images/threat_intel_global_1797236011983.jpg',
} as const;

export interface EnterpriseService {
  id: string;
  index: string;
  title: string;
  summary: string;
  deliverables: string[];
  sla: string;
  compliance: string;
}

export const ENTERPRISE_SERVICES: EnterpriseService[] = [
  {
    id: 'zero-trust',
    index: '01',
    title: 'Zero-Trust Architecture Engineering',
    summary:
      'Design and deploy identity-aware micro-segmentation, mutual TLS service meshes, and continuous cryptographic posture verification across hybrid clouds.',
    deliverables: [
      'Identity & Device Attestation Blueprint',
      'Service Mesh & East-West Policy Automation',
      'Hardware-Backed Key Lifecycle Governance',
    ],
    sla: '99.99% Availability Architecture',
    compliance: 'NIST SP 800-207 · ISO 27001',
  },
  {
    id: 'managed-soc',
    index: '02',
    title: '24/7 Managed Detection & Response',
    summary:
      'Continuous telemetry correlation, behavioral anomaly triage, and automated containment playbooks operated by senior defensive analysts.',
    deliverables: [
      'SIEM & EDR Detection Engineering',
      'Sub-15 Minute Critical Triage SLA',
      'Quarterly Tabletop & Purple-Team Validation',
    ],
    sla: '12 min Mean Time to Contain',
    compliance: 'SOC 2 Type II · MITRE ATT&CK',
  },
  {
    id: 'appsec-audit',
    index: '03',
    title: 'Authorized Application & API Assurance',
    summary:
      'Manual architecture reviews, authorized security assessments, and automated CI/CD verification covering web applications, GraphQL, and REST APIs.',
    deliverables: [
      'OWASP ASVS Level 3 Verification Report',
      'Business Logic & Authorization Audit',
      'Remediation Pairing with Engineering Teams',
    ],
    sla: 'Zero False-Positive Reporting',
    compliance: 'OWASP Top 10 · PCI DSS 4.0',
  },
  {
    id: 'cloud-k8s',
    index: '04',
    title: 'Cloud & Kubernetes Hardening',
    summary:
      'Immutable infrastructure guardrails, admission controllers, runtime container telemetry, and least-privilege IAM refactoring for AWS, GCP, and Azure.',
    deliverables: [
      'CIS Benchmark Automated Policy-as-Code',
      'Supply-Chain SBOM & Image Signing',
      'Runtime eBPF Telemetry Deployment',
    ],
    sla: 'Continuous Drift Enforcement',
    compliance: 'CIS Benchmarks · FedRAMP Ready',
  },
  {
    id: 'incident-response',
    index: '05',
    title: 'Digital Forensics & Incident Readiness',
    summary:
      'Rapid containment retainers, memory and disk artifact preservation, root-cause timeline reconstruction, and executive regulatory reporting.',
    deliverables: [
      '2-Hour Emergency Mobilization Retainer',
      'Forensic Chain-of-Custody Analysis',
      'Post-Incident Hardening & Recovery Plan',
    ],
    sla: '2 hr Global On-Call Retainer',
    compliance: 'NIST SP 800-61 · GDPR Art. 33',
  },
  {
    id: 'ai-security',
    index: '06',
    title: 'AI & LLM Security Governance',
    summary:
      'Evaluate enterprise generative AI pipelines against prompt boundary violations, indirect data leakage, model supply-chain risk, and output validation gaps.',
    deliverables: [
      'OWASP LLM Top 10 Control Matrix',
      'RAG Access-Control Boundary Testing',
      'Guardrail Telemetry & Red-Team Playbooks',
    ],
    sla: 'Full Model Lifecycle Assurance',
    compliance: 'NIST AI RMF · ISO/IEC 42001',
  },
];

export interface CyberLab {
  id: string;
  title: string;
  category: string;
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced' | 'Expert';
  xp: number;
  badge: string;
  duration: string;
  frameworkRef: string;
  objective: string;
  scenarioCode: string;
  question: string;
  options: string[];
  correctIndex: number;
  explanation: string;
  defensiveTakeaway: string;
}

export const LAB_CATEGORIES = [
  'All',
  'Web Security',
  'API Security',
  'Network Security',
  'Cloud Security',
  'Linux',
  'Windows',
  'Active Directory',
  'Docker',
  'Kubernetes',
  'Cryptography',
  'OSINT',
  'Reverse Engineering',
  'Malware Analysis',
  'Threat Hunting',
  'Blue Team',
  'SOC',
  'Incident Response',
  'Digital Forensics',
  'Wireless Security',
  'Mobile Security',
  'IoT Security',
  'ICS Security',
  'AI Security',
] as const;

export const CYBER_LABS: CyberLab[] = [
  {
    id: 'lab-sqli-defense',
    title: 'SQL Injection Prevention & Parameterization',
    category: 'Web Security',
    difficulty: 'Beginner',
    xp: 120,
    badge: 'Query Guardian',
    duration: '20 min',
    frameworkRef: 'OWASP A03:2021 · CWE-89',
    objective: 'Identify why dynamic query concatenation enables unintended database logic and select the resilient defensive remediation.',
    scenarioCode: `// Service layer query review
async function findAccountByEmail(db: Pool, emailInput: string) {
  const query = "SELECT id, role FROM accounts WHERE email = '" + emailInput + "'";
  return db.query(query);
}`,
    question: 'Which architectural change eliminates SQL injection while preserving query performance?',
    options: [
      'Strip single quotes with a regex replace before concatenating the string',
      'Use parameterized prepared statements ($1 placeholders) or a typed ORM query builder',
      'Encode the email parameter in Base64 before appending it to the SQL string',
      'Restrict the HTTP endpoint to POST requests with JSON bodies only',
    ],
    correctIndex: 1,
    explanation: 'Prepared statements separate SQL structure from user-supplied data at the database driver protocol level, ensuring input is never parsed as executable SQL tokens.',
    defensiveTakeaway: 'Always bind parameters through prepared statements and enforce least-privilege database roles.',
  },
  {
    id: 'lab-xss-csp',
    title: 'Cross-Site Scripting (XSS) & Strict CSP',
    category: 'Web Security',
    difficulty: 'Beginner',
    xp: 120,
    badge: 'DOM Sentinel',
    duration: '25 min',
    frameworkRef: 'OWASP A03:2021 · CWE-79',
    objective: 'Audit unsafe DOM rendering patterns and design defense-in-depth browser isolation headers.',
    scenarioCode: `// React notification renderer review
function ProfileBio({ bioHtml }: { bioHtml: string }) {
  return <div dangerouslySetInnerHTML={{ __html: bioHtml }} />;
}`,
    question: 'What is the strongest remediation for rendering user-authored profile bios?',
    options: [
      'Render plain text through standard JSX interpolation and pair with a strict nonce-based Content-Security-Policy',
      'Remove the word "script" case-insensitively on the client side before rendering',
      'Store the HTML string in sessionStorage instead of a database',
      'Enable CORS Access-Control-Allow-Origin: * on the API gateway',
    ],
    correctIndex: 0,
    explanation: 'Standard framework text interpolation automatically escapes HTML control characters, while a strict CSP provides a second layer blocking unauthorized inline script execution.',
    defensiveTakeaway: 'Avoid raw HTML sinks; when rich formatting is required, sanitize with an allowlist parser and enforce strict CSP.',
  },
  {
    id: 'lab-csrf-tokens',
    title: 'CSRF Defense & SameSite Session Architecture',
    category: 'Web Security',
    difficulty: 'Beginner',
    xp: 110,
    badge: 'Session Architect',
    duration: '20 min',
    frameworkRef: 'OWASP A01:2021 · CWE-352',
    objective: 'Prevent unauthorized cross-origin state-changing requests on cookie-authenticated endpoints.',
    scenarioCode: `Set-Cookie: sid=9f81c2e4; Path=/; HttpOnly; Secure
// State-changing route: POST /api/account/email`,
    question: 'Which layered control protects cookie-based state changes from cross-site request forgery?',
    options: [
      'Switch the route from POST to GET so browsers cache it',
      'Set SameSite=Lax or Strict cookies combined with per-session anti-CSRF token validation and Origin verification',
      'Require a custom User-Agent string from the browser',
      'Set a shorter cookie expiration of 24 hours',
    ],
    correctIndex: 1,
    explanation: 'SameSite cookie attributes block cross-site ambient credentials, while synchronizer CSRF tokens and strict Origin header verification prevent forged cross-origin submissions.',
    defensiveTakeaway: 'Combine SameSite=Strict/Lax cookies with server-validated CSRF tokens on all mutating routes.',
  },
  {
    id: 'lab-ssrf-egress',
    title: 'SSRF Mitigation & Cloud Metadata Isolation',
    category: 'API Security',
    difficulty: 'Intermediate',
    xp: 180,
    badge: 'Egress Shield',
    duration: '30 min',
    frameworkRef: 'OWASP A10:2021 · CWE-918',
    objective: 'Protect webhook and URL-preview microservices from reaching internal RFC1918 networks or cloud metadata endpoints.',
    scenarioCode: `// Webhook tester endpoint
app.post('/api/webhooks/test', async (req, res) => {
  const response = await fetch(req.body.targetUrl);
  res.json({ status: response.status });
});`,
    question: 'What combination robustly stops SSRF including DNS rebinding and redirect bypasses?',
    options: [
      'Check if targetUrl starts with "https://" using String.startsWith()',
      'Resolve DNS server-side, reject private/link-local/loopback IP ranges, disable automatic redirects, and enforce egress allowlists',
      'Block the literal string "169.254.169.254" in the URL text',
      'Rate-limit the webhook endpoint to 10 requests per minute',
    ],
    correctIndex: 1,
    explanation: 'Validating resolved IP addresses against private CIDRs, disabling redirects, and isolating outbound traffic through a dedicated egress proxy stops IP encoding and DNS rebinding tricks.',
    defensiveTakeaway: 'Enforce IMDSv2 on cloud instances and route outbound user-triggered fetches through an isolated egress proxy.',
  },
  {
    id: 'lab-idor-authz',
    title: 'Broken Object Level Authorization (IDOR)',
    category: 'API Security',
    difficulty: 'Intermediate',
    xp: 160,
    badge: 'Access Enforcer',
    duration: '25 min',
    frameworkRef: 'OWASP API1:2023 · CWE-639',
    objective: 'Eliminate horizontal privilege escalation on multi-tenant API resources.',
    scenarioCode: `app.get('/api/invoices/:invoiceId', requireAuth, async (req, res) => {
  const invoice = await db.invoices.findById(req.params.invoiceId);
  return res.json(invoice);
});`,
    question: 'Why is this authenticated route still vulnerable, and how must it be fixed?',
    options: [
      'It uses Express params instead of query strings; move invoiceId to req.query',
      'It checks authentication but omits ownership authorization; scope the query by BOTH invoiceId AND req.user.tenantId',
      'It returns JSON instead of an encrypted PDF stream',
      'It should replace sequential IDs with MD5 hashes only',
    ],
    correctIndex: 1,
    explanation: 'Authentication verifies who the caller is, not what they own. Every data access query must bind the authenticated principal or tenant identifier in the WHERE clause.',
    defensiveTakeaway: 'Enforce server-side object ownership checks at the data-access layer alongside non-guessable UUIDs.',
  },
  {
    id: 'lab-jwt-hardening',
    title: 'JWT Cryptographic Verification & Key Hygiene',
    category: 'API Security',
    difficulty: 'Intermediate',
    xp: 175,
    badge: 'Token Auditor',
    duration: '30 min',
    frameworkRef: 'OWASP API2:2023 · CWE-347',
    objective: 'Prevent algorithm confusion, unsigned token acceptance, and claim tampering in federated identity flows.',
    scenarioCode: `// Token validation middleware audit
const payload = jwt.decode(token);
if (payload && payload.role === 'admin') {
  next();
}`,
    question: 'What critical flaws exist in this middleware and what is the correct implementation?',
    options: [
      'jwt.decode() skips signature verification; replace with jwt.verify() enforcing an explicit algorithms allowlist, issuer, audience, and expiry',
      'jwt.decode() is slow; cache the decoded payload in memory for 7 days',
      'Move the role check to the React frontend so the API trusts verified UI routes',
      'Sign tokens with HS256 using the user email as the secret key',
    ],
    correctIndex: 0,
    explanation: 'Decoding Base64URL payloads performs zero cryptographic validation. Always call verify() with explicit algorithm pinning (e.g. RS256/ES256), iss, aud, and exp validation.',
    defensiveTakeaway: 'Never trust unverified JWT headers (alg/kid/jku) and keep access token lifetimes short.',
  },
  {
    id: 'lab-xxe-parsers',
    title: 'XXE Hardening in Enterprise XML Parsers',
    category: 'Web Security',
    difficulty: 'Intermediate',
    xp: 150,
    badge: 'Parser Hardener',
    duration: '25 min',
    frameworkRef: 'OWASP A05:2021 · CWE-611',
    objective: 'Disable DTD processing and external entity resolution in SOAP, SAML, and document ingestion services.',
    scenarioCode: `<!-- Document import pipeline accepts XML invoices -->
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
DocumentBuilder builder = dbf.newDocumentBuilder();`,
    question: 'Which parser configuration definitively prevents XML External Entity (XXE) file disclosure?',
    options: [
      'Reject XML payloads larger than 50 KB',
      'Explicitly disallow DOCTYPE declarations and disable external general/parameter entities on the parser factory',
      'Parse the XML twice to verify tag symmetry',
      'Convert XML files to UTF-16 before parsing',
    ],
    correctIndex: 1,
    explanation: 'Disabling DTDs (disallow-doctype-decl) eliminates both classic XXE file reads and entity expansion denial-of-service attacks.',
    defensiveTakeaway: 'Prefer JSON where possible; when XML is mandatory, lock down DTD and external entity features explicitly.',
  },
  {
    id: 'lab-command-injection',
    title: 'OS Command Injection & Safe Subprocess Execution',
    category: 'Linux',
    difficulty: 'Intermediate',
    xp: 165,
    badge: 'Shell Isolator',
    duration: '25 min',
    frameworkRef: 'OWASP A03:2021 · CWE-78',
    objective: 'Eliminate shell metacharacter interpretation when invoking system diagnostic tools.',
    scenarioCode: `// Diagnostic ping helper
exec("ping -c 2 " + userHost, (err, stdout) => res.send(stdout));`,
    question: 'What is the safest engineering approach to execute system utilities or diagnostics?',
    options: [
      'Filter out semicolons ";" from userHost before calling exec()',
      'Use native language libraries or execFile/spawn with shell: false, an explicit argument array, and strict allowlist hostname validation',
      'Wrap userHost in double quotes inside the exec() string',
      'Run the Node.js server with root privileges inside a VM',
    ],
    correctIndex: 1,
    explanation: 'exec() spawns a shell that interprets operators like backticks, $(), pipes, and newlines. Using native APIs or execFile() with shell: false prevents shell parsing entirely.',
    defensiveTakeaway: 'Avoid shell spawning completely; pass structured argument vectors and validate inputs against strict allowlists.',
  },
  {
    id: 'lab-path-traversal',
    title: 'Path Traversal & Canonical Containment',
    category: 'Web Security',
    difficulty: 'Beginner',
    xp: 130,
    badge: 'Filesystem Warden',
    duration: '20 min',
    frameworkRef: 'OWASP A01:2021 · CWE-22',
    objective: 'Prevent directory escape when serving user-requested report downloads.',
    scenarioCode: `app.get('/api/reports', (req, res) => {
  const filePath = path.join('/srv/reports', String(req.query.name));
  res.sendFile(filePath);
});`,
    question: 'How do you guarantee a resolved file path cannot escape /srv/reports?',
    options: [
      'Replace "../" once using string.replace("../", "")',
      'Resolve the canonical path with path.resolve(), verify it starts with baseDir + path.sep, and map indirect report IDs from a database',
      'Check that the filename ends with ".pdf"',
      'Hide the /srv/reports directory using a leading dot',
    ],
    correctIndex: 1,
    explanation: 'Single-pass string replacement can be bypassed by nested sequences, and path.join still normalizes upward traversal. Canonical prefix checking and indirect database ID lookups close the flaw completely.',
    defensiveTakeaway: 'Reference downloadable files by opaque database UUIDs rather than raw filesystem paths.',
  },
  {
    id: 'lab-race-conditions',
    title: 'Race Conditions & Business Logic Atomicity',
    category: 'API Security',
    difficulty: 'Advanced',
    xp: 220,
    badge: 'Concurrency Master',
    duration: '35 min',
    frameworkRef: 'CWE-362 · Business Logic',
    objective: 'Prevent double-redemption and TOCTOU (Time-of-Check to Time-of-Use) defects in financial and quota systems.',
    scenarioCode: `// Voucher redemption flow
const balance = await getBalance(userId);
if (balance >= amount) {
  await deductBalance(userId, amount);
  await issueCredit(userId, amount);
}`,
    question: 'Which database pattern prevents parallel requests from overdrawing the account?',
    options: [
      'Add a 500ms setTimeout delay on the frontend button',
      'Wrap the check and update in a single atomic conditional SQL UPDATE (WHERE balance >= $1) or SERIALIZABLE transaction with SELECT FOR UPDATE and idempotency keys',
      'Log the user IP address after issuing credit',
      'Move the balance check into a browser cookie',
    ],
    correctIndex: 1,
    explanation: 'Atomic conditional updates or row-level locks serialize concurrent balance mutations inside PostgreSQL, preventing two simultaneous requests from passing the same pre-update check.',
    defensiveTakeaway: 'Enforce financial invariants with database constraints, row locks, and client-supplied idempotency keys.',
  },
  {
    id: 'lab-packet-analysis',
    title: 'Packet Analysis & Suspicious C2 Beaconing',
    category: 'Network Security',
    difficulty: 'Intermediate',
    xp: 190,
    badge: 'Packet Hunter',
    duration: '35 min',
    frameworkRef: 'MITRE T1071 · Wireshark',
    objective: 'Inspect periodic HTTPS and DNS telemetry to differentiate automated C2 beaconing from normal user traffic.',
    scenarioCode: `Telemetry excerpt (Zeek conn.log / Wireshark):
10.20.4.18 -> 198.51.100.44:443  bytes=512  interval=60.02s  JA4=t13d1516h2_...
10.20.4.18 -> 198.51.100.44:443  bytes=512  interval=59.98s  JA4=t13d1516h2_...
10.20.4.18 -> 198.51.100.44:443  bytes=512  interval=60.01s  JA4=t13d1516h2_...`,
    question: 'Which analytical signal most strongly flags this flow for SOC escalation?',
    options: [
      'The destination port is TCP 443',
      'Low-jitter periodic connection intervals with near-identical small payload sizes and an uncommon TLS client fingerprint to an uncategorized IP',
      'The internal host is in the 10.20.0.0/16 subnet',
      'The connection uses IPv4 instead of IPv6',
    ],
    correctIndex: 1,
    explanation: 'Beaconing implants often check in at regular intervals (even with small jitter) using non-browser TLS stacks (distinct JA4 fingerprints) and uniform heartbeats.',
    defensiveTakeaway: 'Combine Zeek flow metadata, JA4/JA3 TLS fingerprinting, and interval variance analysis in threat hunting.',
  },
  {
    id: 'lab-soc-log-analysis',
    title: 'SOC Log Analysis & Kerberoasting Detection',
    category: 'SOC',
    difficulty: 'Advanced',
    xp: 230,
    badge: 'Tier-3 Responder',
    duration: '40 min',
    frameworkRef: 'MITRE T1558.003 · Active Directory',
    objective: 'Identify anomalous Kerberos service ticket requests inside Windows Security Event Logs.',
    scenarioCode: `Event ID: 4769 (Kerberos Service Ticket Requested)
Account Name: j.miller@corp.local
Service Name: MSSQLSvc/fin-db01.corp.local
Ticket Encryption Type: 0x17 (RC4-HMAC)
Burst Count: 34 distinct SPNs requested in 4 seconds`,
    question: 'What combination of log indicators confirms high-confidence Kerberoasting activity?',
    options: [
      'A single AES-256 ticket request during morning login',
      'Rapid burst of Event ID 4769 requests across many service principal names (SPNs), especially requesting RC4 (0x17) encryption from a standard user account',
      'Event ID 4624 interactive logon on a workstation',
      'Scheduled Group Policy refresh every 90 minutes',
    ],
    correctIndex: 1,
    explanation: 'Requesting numerous SPN tickets in seconds—particularly downgrading to RC4 (0x17)—is a classic signature of automated Kerberoasting enumeration.',
    defensiveTakeaway: 'Migrate service accounts to gMSA with 120+ character rotating passwords, disable RC4 where feasible, and alert on 4769 bursts.',
  },
  {
    id: 'lab-k8s-rbac',
    title: 'Kubernetes Least-Privilege & Pod Security',
    category: 'Kubernetes',
    difficulty: 'Advanced',
    xp: 240,
    badge: 'Cluster Defender',
    duration: '40 min',
    frameworkRef: 'CIS Kubernetes · Pod Security',
    objective: 'Harden container manifests to eliminate container escape vectors and excessive cluster permissions.',
    scenarioCode: `securityContext:
  privileged: true
  runAsUser: 0
volumes:
  - name: host-root
    hostPath:
      path: /`,
    question: 'Which hardening baseline eliminates the primary container breakout risks shown above?',
    options: [
      'Keep privileged: true but rename the pod to system-helper',
      'Enforce Pod Security Standards (Restricted): privileged: false, runAsNonRoot: true, readOnlyRootFilesystem: true, drop ALL capabilities, and remove hostPath mounts',
      'Expose the Kubernetes API server publicly for easier monitoring',
      'Mount /var/run/docker.sock instead of /',
    ],
    correctIndex: 1,
    explanation: 'Privileged containers with root hostPath mounts trivially compromise the underlying node. Enforcing Restricted Pod Security Admission removes root, Linux capabilities, and host filesystem access.',
    defensiveTakeaway: 'Adopt Kubernetes Pod Security Admission (Restricted profile) and audit ClusterRoleBindings continuously.',
  },
  {
    id: 'lab-malware-yara',
    title: 'Malware Detection Engineering with YARA',
    category: 'Malware Analysis',
    difficulty: 'Advanced',
    xp: 250,
    badge: 'Signature Engineer',
    duration: '45 min',
    frameworkRef: 'MITRE T1027 · Blue Team',
    objective: 'Author high-precision, low-false-positive YARA rules for triage in isolated analysis sandboxes.',
    scenarioCode: `rule Suspicious_Loader_Triage {
  strings:
    $mz = { 4D 5A }
    $api1 = "VirtualAlloc" ascii
    $api2 = "WriteProcessMemory" ascii
    $cfg = "ALX_SANDBOX_MARKER_9921" ascii
  condition:
    $mz at 0 and filesize < 2MB and all of ($api*) and $cfg
}`,
    question: 'Why does combining magic bytes ($mz at 0), filesize bounds, and specific artifacts improve YARA rule quality?',
    options: [
      'It increases CPU usage so scans run slower and deeper',
      'Short-circuiting on header offset and filesize prevents scanning huge benign files and drastically lowers false positives',
      'YARA requires every rule to match files under 2MB',
      'It automatically decrypts packed binaries during scanning',
    ],
    correctIndex: 1,
    explanation: 'Evaluating fast conditions like header offset (uint16(0) == 0x5A4D) and filesize first improves scanner throughput while combining unique configuration artifacts prevents false alerts on legitimate software.',
    defensiveTakeaway: 'Always benchmark YARA rules against a clean corpus of signed OS and enterprise binaries before production rollout.',
  },
  {
    id: 'lab-ai-prompt-guard',
    title: 'AI Security: Indirect Prompt Injection Defense',
    category: 'AI Security',
    difficulty: 'Advanced',
    xp: 240,
    badge: 'AI Safety Guardian',
    duration: '35 min',
    frameworkRef: 'OWASP LLM01:2025 · NIST AI RMF',
    objective: 'Architect retrieval-augmented AI agents so untrusted external documents cannot hijack privileged tool calls.',
    scenarioCode: `// RAG Agent workflow
1. Fetch external webpage or user email
2. Insert raw text directly into system prompt
3. Allow model to invoke sendEmail() and deleteRecords() autonomously`,
    question: 'Which architectural pattern mitigates indirect prompt injection impact in tool-using AI agents?',
    options: [
      'Ask the model politely in the system prompt to ignore bad instructions and rely solely on that',
      'Enforce strict privilege separation: delimit untrusted data, apply least-privilege read-only scopes, validate structured tool arguments server-side, and require human confirmation for high-impact actions',
      'Increase the model temperature to 1.5',
      'Hide the API endpoint path from the frontend',
    ],
    correctIndex: 1,
    explanation: 'Prompt wording alone is probabilistic and bypassable. Deterministic security comes from capability least-privilege, strict schema validation, output filtering, and human-in-the-loop approval for destructive actions.',
    defensiveTakeaway: 'Treat all retrieved external text as untrusted input and enforce authorization outside the LLM.',
  },
  {
    id: 'lab-memory-forensics',
    title: 'Digital Forensics & Volatile Memory Triage',
    category: 'Digital Forensics',
    difficulty: 'Expert',
    xp: 280,
    badge: 'Forensic Investigator',
    duration: '45 min',
    frameworkRef: 'NIST SP 800-86 · Volatility 3',
    objective: 'Establish order-of-volatility evidence collection and detect fileless process hollowing artifacts.',
    scenarioCode: `Volatility 3 Triage Sequence:
1. windows.pslist / windows.pstree
2. windows.netscan
3. windows.malfind
4. windows.cmdline`,
    question: 'Why must RAM acquisition happen before powering down or rebooting a suspected compromised endpoint?',
    options: [
      'Disk drives delete their partition tables on reboot',
      'Volatile memory holds unencrypted process memory, injected code, active network sockets, and runtime keys that vanish upon power loss',
      'RAM acquisition is faster than checking browser bookmarks',
      'Powering off automatically triggers Windows Update',
    ],
    correctIndex: 1,
    explanation: 'Order of volatility prioritizes ephemeral evidence: CPU registers, memory (RAM), active network state, and then persistent disk storage. Fileless threats may exist exclusively in RAM.',
    defensiveTakeaway: 'Document chain-of-custody hashes (SHA-256) immediately upon capturing memory and disk images.',
  },
  {
    id: 'lab-docker-supply-chain',
    title: 'Docker Image Hardening & Distroless Builds',
    category: 'Docker',
    difficulty: 'Intermediate',
    xp: 160,
    badge: 'Container Minimalist',
    duration: '25 min',
    frameworkRef: 'CIS Docker · SLSA Level 3',
    objective: 'Reduce container attack surface using multi-stage builds, pinned image digests, and non-root execution.',
    scenarioCode: `FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
CMD ["node", "server.js"]`,
    question: 'Which set of Dockerfile improvements best hardens this production image?',
    options: [
      'Add apt-get install curl netcat vim for easier production debugging',
      'Pin exact SHA-256 base digests, use multi-stage distroless/slim runtime images, run as a dedicated non-root USER, and generate an SBOM',
      'Embed production API secrets inside ENV lines in the Dockerfile',
      'Use FROM ubuntu:latest so all packages are available',
    ],
    correctIndex: 1,
    explanation: 'Mutable tags like :latest undermine reproducibility, and shipping build tools/shells inside runtime containers widens post-compromise utility. Pinned digests + distroless + non-root minimize exposure.',
    defensiveTakeaway: 'Sign container images with Cosign and verify signatures at cluster admission time.',
  },
  {
    id: 'lab-crypto-storage',
    title: 'Modern Password Hashing & Key Management',
    category: 'Cryptography',
    difficulty: 'Beginner',
    xp: 140,
    badge: 'Cipher Steward',
    duration: '20 min',
    frameworkRef: 'OWASP A02:2021 · CWE-916',
    objective: 'Select memory-hard password derivation functions resilient against GPU/ASIC offline cracking.',
    scenarioCode: `// Legacy credential check
const storedHash = crypto.createHash('sha256').update(password).digest('hex');`,
    question: 'Why is unsalted SHA-256 unsuitable for password storage, and what should replace it?',
    options: [
      'SHA-256 is too slow for login forms; use MD5 instead',
      'Fast cryptographic hashes allow billions of guesses per second on GPUs; migrate to Argon2id (or scrypt/bcrypt) with a unique per-user cryptographic salt',
      'Encrypt passwords with AES-ECB using a hardcoded key',
      'Hash the password twice with SHA-1',
    ],
    correctIndex: 1,
    explanation: 'SHA-256 is designed for high-speed integrity checks, not password stretching. Argon2id imposes configurable memory and CPU cost per attempt and uses unique random salts to defeat rainbow tables.',
    defensiveTakeaway: 'Use Argon2id with OWASP-recommended memory/iteration parameters and never roll custom cryptography.',
  },
];

export interface LearningRoadmap {
  id: string;
  title: string;
  track: 'Foundation' | 'Offensive (Authorized)' | 'Defensive' | 'Engineering';
  duration: string;
  level: string;
  summary: string;
  modules: string[];
  tryHackMe: string;
  hackTheBox: string;
}

export const ACADEMY_ROADMAPS: LearningRoadmap[] = [
  {
    id: 'roadmap-beginner',
    title: 'Cybersecurity Foundations',
    track: 'Foundation',
    duration: '6 Weeks',
    level: 'Beginner',
    summary: 'Build rock-solid fluency in TCP/IP networking, operating systems, CIA triad, identity principles, and defensive fundamentals.',
    modules: ['Networking & OSI Model', 'Linux CLI & Permissions', 'Windows Internals', 'Security Controls & Risk'],
    tryHackMe: 'Pre-Security & Introduction to Cyber Security',
    hackTheBox: 'Getting Started & Linux Fundamentals',
  },
  {
    id: 'roadmap-networking',
    title: 'Network Security & Traffic Analysis',
    track: 'Foundation',
    duration: '8 Weeks',
    level: 'Beginner – Intermediate',
    summary: 'Master routing, subnetting, TLS handshakes, firewall architecture, IDS/IPS rules, and deep packet analysis.',
    modules: ['Subnetting & CIDR Mastery', 'DNS, BGP & TLS Internals', 'Wireshark & Zeek Telemetry', 'Zero-Trust Segmentation'],
    tryHackMe: 'Network Fundamentals & Wireshark 101',
    hackTheBox: 'Introduction to Networking & Traffic Analysis',
  },
  {
    id: 'roadmap-linux',
    title: 'Linux Security & Hardening',
    track: 'Foundation',
    duration: '6 Weeks',
    level: 'Beginner – Intermediate',
    summary: 'Harden Linux servers using namespaces, SELinux/AppArmor, auditd, systemd sandboxing, and SSH key policies.',
    modules: ['Filesystem & PAM Architecture', 'auditd & Journald Telemetry', 'nftables & Kernel Sysctl', 'Container Isolation'],
    tryHackMe: 'Linux Fundamentals Parts 1–3',
    hackTheBox: 'Linux Fundamentals & Hardening',
  },
  {
    id: 'roadmap-python',
    title: 'Python for Security Automation',
    track: 'Engineering',
    duration: '8 Weeks',
    level: 'Intermediate',
    summary: 'Write clean defensive tooling for log enrichment, API posture checks, YARA automation, and threat intel correlation.',
    modules: ['Async HTTP & API Clients', 'Log Parsing & Regex Engineering', 'Cryptography & Hashing Libraries', 'SOAR Playbook Scripting'],
    tryHackMe: 'Python Basics & Security Automation',
    hackTheBox: 'Intro to Python 3 for Security',
  },
  {
    id: 'roadmap-websec',
    title: 'Web & API Security Specialist',
    track: 'Offensive (Authorized)',
    duration: '12 Weeks',
    level: 'Intermediate',
    summary: 'Deep dive into OWASP Top 10, OWASP API Top 10, OAuth/OIDC security, browser security headers, and authorized testing.',
    modules: ['HTTP/2, Cookies & SameSite', 'Injection & Deserialization Defense', 'AuthN/AuthZ & JWT Audits', 'GraphQL & Microservice Security'],
    tryHackMe: 'Web Fundamentals & OWASP Top 10',
    hackTheBox: 'CPTS Web Application Security Track',
  },
  {
    id: 'roadmap-cloud',
    title: 'Cloud & Kubernetes Security',
    track: 'Engineering',
    duration: '10 Weeks',
    level: 'Intermediate – Advanced',
    summary: 'Secure AWS, GCP, and Kubernetes fleets with IAM least-privilege, Policy-as-Code, runtime eBPF, and SBOM attestation.',
    modules: ['Cloud IAM & Federation', 'VPC Egress & Private Service Connect', 'Kubernetes RBAC & Admission', 'Terraform Security Scanning'],
    tryHackMe: 'DevSecOps & Cloud Foundations',
    hackTheBox: 'Cloud Security & Kubernetes Tracks',
  },
  {
    id: 'roadmap-soc',
    title: 'SOC Analyst & Threat Hunter',
    track: 'Defensive',
    duration: '12 Weeks',
    level: 'Intermediate – Advanced',
    summary: 'Operate modern SIEM/EDR consoles, write Sigma & KQL detections, triage alerts, and hunt stealthy persistence.',
    modules: ['SIEM Correlation & KQL/SPL', 'Windows & Linux Event Forensics', 'MITRE ATT&CK Hypothesis Hunting', 'Incident Containment Playbooks'],
    tryHackMe: 'SOC Level 1 & SOC Level 2 Paths',
    hackTheBox: 'CDSA (Certified Defensive Security Analyst)',
  },
  {
    id: 'roadmap-forensics',
    title: 'Digital Forensics & Malware Analyst',
    track: 'Defensive',
    duration: '14 Weeks',
    level: 'Advanced',
    summary: 'Perform isolated static/dynamic malware triage, Volatility memory forensics, Ghidra reverse engineering, and YARA authoring.',
    modules: ['Disk & Registry Forensics', 'RAM Acquisition & Volatility 3', 'Static PE/ELF Analysis & Ghidra', 'YARA & Behavioral Sandboxing'],
    tryHackMe: 'Digital Forensics & Incident Response',
    hackTheBox: 'Reverse Engineering & Forensics Tracks',
  },
  {
    id: 'roadmap-purple',
    title: 'Red, Blue & Purple Team Leadership',
    track: 'Offensive (Authorized)',
    duration: '16 Weeks',
    level: 'Advanced',
    summary: 'Coordinate authorized adversary emulation with continuous detection validation and measurable risk reduction.',
    modules: ['Authorized Threat Emulation Planning', 'Atomic Detection Validation', 'Active Directory Resilience', 'Executive Risk Metrics'],
    tryHackMe: 'Red Teaming & Purple Team Labs',
    hackTheBox: 'CPTS & CAPE Enterprise Labs',
  },
  {
    id: 'roadmap-architect',
    title: 'Enterprise Security Architect',
    track: 'Engineering',
    duration: '16 Weeks',
    level: 'Expert',
    summary: 'Lead organization-wide Zero Trust transformation, threat modeling at scale, cryptographic governance, and board advisory.',
    modules: ['STRIDE & PASTA Threat Modeling', 'Global Zero-Trust Architecture', 'Compliance & Risk Governance', 'AI & Post-Quantum Readiness'],
    tryHackMe: 'Security Engineering & Governance',
    hackTheBox: 'Enterprise Architecture Scenarios',
  },
];

export interface CertificationItem {
  id: string;
  vendor: string;
  name: string;
  code: string;
  level: 'Entry' | 'Intermediate' | 'Advanced' | 'Expert';
  focus: string;
  renewal: string;
}

export const CERTIFICATIONS: CertificationItem[] = [
  {id: 'cert-secplus', vendor: 'CompTIA', name: 'Security+ & CySA+', code: 'SY0-701 / CS0-003', level: 'Entry', focus: 'Core security operations, threat management, and enterprise architecture.', renewal: '3 Years (CEUs)'},
  {id: 'cert-cisco', vendor: 'Cisco', name: 'CyberOps Professional & CCNP Security', code: '350-201 / 350-701', level: 'Intermediate', focus: 'SOC operations, network defense, NGFW, and secure telemetry.', renewal: '3 Years'},
  {id: 'cert-msft', vendor: 'Microsoft', name: 'Cybersecurity Architect Expert', code: 'SC-100 / SC-200', level: 'Advanced', focus: 'Zero-Trust strategy, Microsoft Sentinel, Defender XDR, and Entra ID.', renewal: 'Annual Online'},
  {id: 'cert-aws', vendor: 'AWS', name: 'AWS Certified Security – Specialty', code: 'SCS-C02', level: 'Advanced', focus: 'Cloud IAM, KMS cryptography, incident response, and VPC defense.', renewal: '3 Years'},
  {id: 'cert-google', vendor: 'Google', name: 'Professional Cloud Security Engineer', code: 'GCP-PCSE', level: 'Advanced', focus: 'Google Cloud Zero Trust, BeyondCorp, Cloud Armor, and Chronicle SIEM.', renewal: '2 Years'},
  {id: 'cert-iso', vendor: 'ISO / PECB', name: 'ISO/IEC 27001 Lead Implementer & Auditor', code: 'ISO-27001:2022', level: 'Advanced', focus: 'Information Security Management Systems (ISMS) and global audit assurance.', renewal: '3 Years'},
  {id: 'cert-ecc', vendor: 'EC-Council', name: 'Certified Ethical Hacker (Practical)', code: 'CEH Practical', level: 'Intermediate', focus: 'Authorized assessment methodology and defensive vulnerability awareness.', renewal: '3 Years'},
  {id: 'cert-offsec', vendor: 'OffSec', name: 'OSCP & OSDA', code: 'PEN-200 / SOC-200', level: 'Expert', focus: 'Hands-on 24-hour practical assessments for authorized offensive and SOC defense.', renewal: 'Lifetime'},
  {id: 'cert-htb', vendor: 'Hack The Box', name: 'CPTS & CDSA', code: 'HTB-CPTS / CDSA', level: 'Advanced', focus: 'Practical enterprise reporting, detection engineering, and incident investigation.', renewal: 'Lifetime'},
  {id: 'cert-thm', vendor: 'TryHackMe', name: 'SAL1 Security Analyst Level 1', code: 'THM-SAL1', level: 'Entry', focus: 'Simulated SOC alert triage, log investigation, and practical reporting.', renewal: '3 Years'},
  {id: 'cert-isc2', vendor: 'ISC²', name: 'CISSP & CCSP', code: 'CISSP / CCSP', level: 'Expert', focus: 'Executive security engineering, governance, risk, and cloud architecture.', renewal: '3 Years (CPEs)'},
];

export interface ShowcaseProject {
  id: string;
  title: string;
  category: string;
  summary: string;
  stack: string;
  targetSection: SectionId;
  metrics: string;
}

export const SHOWCASE_PROJECTS: ShowcaseProject[] = [
  {
    id: 'proj-jarvis',
    title: 'Jarvis Cybersecurity AI',
    category: 'AI Copilot',
    summary: 'Real-time voice and natural-language security analyst powered by Gemini for OWASP, MITRE ATT&CK, CVE analysis, and command guidance.',
    stack: 'Gemini API · Web Speech API · Express',
    targetSection: 'dashboard',
    metrics: 'Sub-2s defensive reasoning',
  },
  {
    id: 'proj-soc-dash',
    title: 'Global SOC Command Dashboard',
    category: 'Telemetry',
    summary: 'Unified security operations workspace combining real-time firewall status, attack analytics, CVE stream, and host health metrics.',
    stack: 'React · Recharts · PostgreSQL',
    targetSection: 'dashboard',
    metrics: '18 live telemetry widgets',
  },
  {
    id: 'proj-vault',
    title: 'Cryptographic Password & Hash Suite',
    category: 'Cryptography',
    summary: 'Client-side CSPRNG password generator, entropy analyzer, SHA-256/512 generator, hash identifier, and JWT inspector.',
    stack: 'Web Crypto API · TypeScript',
    targetSection: 'utilities',
    metrics: '100% browser-local crypto',
  },
  {
    id: 'proj-netscan',
    title: 'Live Network & TLS Inspector',
    category: 'Network Diagnostics',
    summary: 'Authorized DNS record resolver, TLS certificate chain validator, HTTP security header grader, and CIDR/subnet calculator.',
    stack: 'Node TLS · DNS/Promises · SSRF Guard',
    targetSection: 'utilities',
    metrics: 'Real-time DNS & TLS probes',
  },
  {
    id: 'proj-threat-intel',
    title: 'Threat Intelligence & KEV Portal',
    category: 'Intelligence',
    summary: 'Searchable CVE, CISA KEV, Patch Tuesday, and APT advisory console with severity triage and MITRE ATT&CK mapping.',
    stack: 'Structured Intel · Drizzle ORM',
    targetSection: 'threats',
    metrics: 'Severity & KEV filtering',
  },
  {
    id: 'proj-tool-encyc',
    title: 'Security Tool Encyclopedia',
    category: 'Knowledge',
    summary: 'Authorized educational field manual detailing installation, legal use cases, guides, and pitfalls for 40+ industry tools.',
    stack: '40+ Curated Modules · Bookmarks',
    targetSection: 'tools',
    metrics: '40 enterprise tools indexed',
  },
  {
    id: 'proj-osint-kit',
    title: 'OSINT & Reconnaissance Reference',
    category: 'OSINT',
    summary: 'Structured defensive attack-surface discovery workflows covering Amass, Shodan, Subfinder, theHarvester, and certificate transparency.',
    stack: 'Attack Surface Management',
    targetSection: 'tools',
    metrics: 'Authorized ASM workflows',
  },
  {
    id: 'proj-api-audit',
    title: 'API & Web Header Grader',
    category: 'AppSec',
    summary: 'Automated probe evaluating HSTS, CSP, X-Frame-Options, Referrer-Policy, and TLS cipher posture on authorized public endpoints.',
    stack: 'HTTP Security Headers · TLS 1.3',
    targetSection: 'utilities',
    metrics: '6 core browser headers',
  },
];

export interface BlogArticle {
  id: string;
  title: string;
  category: string;
  date: string;
  readTime: string;
  author: string;
  excerpt: string;
  content: string[];
}

export const BLOG_ARTICLES: BlogArticle[] = [
  {
    id: 'blog-zero-trust-2026',
    title: 'Designing Zero-Trust Identity Perimeters for Multi-Cloud Fleets',
    category: 'Cloud',
    date: 'December 2026',
    readTime: '7 min read',
    author: 'ALX Architecture Research Group',
    excerpt: 'Why static VPN perimeters fail under modern microservice topologies and how workload identity federation closes lateral movement paths.',
    content: [
      'Traditional castle-and-moat VPN architectures grant overly broad east-west visibility once a single credential or endpoint is compromised. In multi-cloud production environments, ephemeral workloads require cryptographic identity tied to hardware or OIDC attestation rather than static IP allowlists.',
      'Implementing SPIFFE/SPIRE or native cloud workload identity federation enables short-lived mutual TLS certificates rotated automatically every hour. Combined with policy-as-code enforcement at ingress and service-mesh sidecars, every RPC call is authenticated and authorized explicitly.',
      'Start migration iteratively: instrument east-west flow logs first, map legitimate service dependency graphs, enforce audit-only policies for two sprint cycles, and then switch critical payment and identity namespaces to strict enforcement.',
    ],
  },
  {
    id: 'blog-ai-guardrails',
    title: 'Securing Enterprise RAG Pipelines Against Indirect Prompt Injection',
    category: 'AI',
    date: 'November 2026',
    readTime: '6 min read',
    author: 'ALX AI Security Lab',
    excerpt: 'A practical engineering architecture for isolating untrusted retrieved documents from privileged model actions and API tool calls.',
    content: [
      'When enterprise AI assistants ingest external PDFs, support tickets, or web pages via Retrieval-Augmented Generation, data and control channels converge inside a single token window. Relying purely on prompt wording to separate instructions from data is inherently fragile.',
      'Defense-in-depth for agentic AI applies classic capability security: enforce document-level ACLs inside the vector search query before chunks ever enter context, validate every tool invocation against deterministic server-side schemas, and gate state-mutating actions behind explicit user confirmation.',
      'Logging structured prompt provenance, tool parameters, and anomaly scores into your existing SIEM ensures SOC teams maintain full visibility into AI-assisted operations.',
    ],
  },
  {
    id: 'blog-ebpf-linux',
    title: 'Runtime Linux Visibility with eBPF and Kernel Audit Streams',
    category: 'Linux',
    date: 'November 2026',
    readTime: '8 min read',
    author: 'ALX Systems Defense Team',
    excerpt: 'Moving beyond noisy log scrapers to low-overhead eBPF sensors that observe process execution, socket creation, and file integrity.',
    content: [
      'Legacy host agents frequently struggle with container churn and high CPU overhead on dense Kubernetes nodes. Extended Berkeley Packet Filter (eBPF) programs verified by the Linux kernel attach safely to tracepoints and LSM hooks with negligible latency impact.',
      'By correlating process lineage (execve), outbound socket destinations, and container cgroup metadata directly inside kernel space, blue teams detect unexpected shells inside distroless pods or credential reads from /proc within milliseconds.',
      'Pair eBPF observability with immutable root filesystems and dropped Linux capabilities so prevention and detection reinforce one another.',
    ],
  },
  {
    id: 'blog-cisa-kev-triage',
    title: 'Risk-Based Patching: Combining CVSS, EPSS, and CISA KEV',
    category: 'Threat Intelligence',
    date: 'October 2026',
    readTime: '5 min read',
    author: 'ALX Threat Intel Desk',
    excerpt: 'How high-performing vulnerability management programs cut alert fatigue by prioritizing actively exploited flaws over raw CVSS scores.',
    content: [
      'Thousands of new CVEs are published each month, yet fewer than five percent see real-world exploitation in the wild. Treating every CVSS 9.0+ score with identical urgency burns out engineering teams while leaving actively targeted CVSS 7.5 flaws exposed.',
      'A modern risk-based SLA merges three signals: active exploitation status from the CISA Known Exploited Vulnerabilities (KEV) catalog, 30-day exploitation probability from EPSS, and internal asset exposure (internet-facing vs. isolated internal segment).',
      'Automating SBOM ingestion from CI/CD pipelines allows teams to pinpoint affected containers in seconds whenever a critical advisory lands on Patch Tuesday.',
    ],
  },
  {
    id: 'blog-soc-career',
    title: 'From Beginner to Senior Security Engineer: A Practical 12-Month Blueprint',
    category: 'Career',
    date: 'October 2026',
    readTime: '6 min read',
    author: 'ALX Cyber Academy',
    excerpt: 'Cut through certification noise with a project-driven roadmap covering networking, Linux, Python, cloud hardening, and defensive labs.',
    content: [
      'Breaking into cybersecurity rarely happens by memorizing acronyms alone. Hiring managers consistently favor candidates who understand how systems operate before trying to secure them: TCP handshakes, Linux permissions, HTTP authentication, and cloud IAM policies.',
      'Months 1–3 should focus on networking, Linux CLI, and basic scripting. Months 4–6 transition into hands-on defensive labs, SIEM log triage, and web security fundamentals. Months 7–12 focus on building demonstrable projects—detection rules, hardened Terraform modules, and documented lab write-ups.',
      'Pair practical lab consistency with one well-aligned certification such as Security+, CDSA, or AWS Security Specialty to validate breadth.',
    ],
  },
  {
    id: 'blog-tls-postquantum',
    title: 'Preparing Enterprise PKI for Hybrid Post-Quantum Cryptography',
    category: 'Networking',
    date: 'September 2026',
    readTime: '7 min read',
    author: 'ALX Cryptography Group',
    excerpt: 'Understanding NIST ML-KEM (Kyber) hybrid TLS 1.3 key exchanges and building a cryptographic inventory ahead of harvest-now-decrypt-later risks.',
    content: [
      'Long-lived sensitive records transmitted today face harvest-now, decrypt-later exposure if protected solely by classical elliptic-curve key exchange. Modern TLS 1.3 implementations now support hybrid X25519MLKEM768 key agreement, pairing classical ECDH with NIST-standardized lattice cryptography.',
      'Before flipping switches across production load balancers, conduct a cryptographic bill of materials (CBOM) audit across ingress gateways, internal mTLS meshes, and legacy middleboxes that may choke on larger ClientHello handshakes.',
      'Crypto-agility—the ability to rotate algorithms and certificate authorities via automation—is the single highest-leverage investment an enterprise can make today.',
    ],
  },
];
