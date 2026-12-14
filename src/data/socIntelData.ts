export interface DetectionRule {
  id: string;
  format: 'Sigma' | 'YARA';
  title: string;
  severity: 'Critical' | 'High' | 'Medium';
  mitreId: string;
  tactic: string;
  logSource: string;
  description: string;
  code: string;
}

export interface MitreNavigatorTactic {
  tactic: string;
  id: string;
  techniques: Array<{
    id: string;
    name: string;
    coverage: 'Automated' | 'Monitored' | 'Planned';
    detections: number;
  }>;
}

export interface HuntingQuery {
  id: string;
  title: string;
  platform: 'KQL' | 'Splunk SPL' | 'Elastic EQL';
  tactic: string;
  hypothesis: string;
  query: string;
}

export interface IocEntry {
  id: string;
  indicator: string;
  type: 'IPv4' | 'Domain' | 'SHA-256' | 'URL';
  confidence: number;
  severity: 'Critical' | 'High' | 'Medium';
  family: string;
  firstSeen: string;
  mitre: string;
  recommendation: string;
}

export interface CweEntry {
  id: string;
  name: string;
  category: string;
  prevalence: string;
  summary: string;
  mitigation: string;
}

export interface CapecEntry {
  id: string;
  name: string;
  likelihood: 'High' | 'Medium' | 'Low';
  severity: 'Very High' | 'High' | 'Medium';
  relatedCwe: string;
  summary: string;
  defense: string;
}

export interface MalwareFamily {
  id: string;
  name: string;
  type: string;
  platform: string;
  firstObserved: string;
  tactics: string[];
  detectionFocus: string;
  mitigation: string;
}

export interface RansomwareGroup {
  id: string;
  name: string;
  status: 'Active' | 'Disrupted' | 'Rebranded';
  targetSectors: string[];
  initialAccess: string;
  encryptionNotes: string;
  defensePriority: string;
}

export interface PatchTrackingItem {
  id: string;
  vendor: string;
  product: string;
  cve: string;
  severity: 'Critical' | 'High' | 'Medium';
  releaseDate: string;
  slaTarget: string;
  fleetCoverage: number;
  status: 'Deployed' | 'Rolling Out' | 'Scheduled';
}

export interface CyberNewsItem {
  id: string;
  title: string;
  category:
    | 'Latest CVEs'
    | 'Security Research'
    | 'Threat Reports'
    | 'Vendor Advisories'
    | 'Patch Updates'
    | 'Bug Bounty News'
    | 'AI Security News'
    | 'Open Source Security'
    | 'Gov Security Alerts';
  date: string;
  source: string;
  severity: 'Critical' | 'High' | 'Advisory';
  summary: string;
  takeaway: string;
}

export const DETECTION_RULES: DetectionRule[] = [
  {
    id: 'sig-01',
    format: 'Sigma',
    title: 'Suspicious Encoded Command Execution from Web Server Worker',
    severity: 'Critical',
    mitreId: 'T1059',
    tactic: 'Execution',
    logSource: 'Linux Auditd / Process Creation',
    description:
      'Detects web server processes spawning interactive shells or base64-decoded command pipelines indicative of unauthorized command execution.',
    code: `title: Web Server Spawning Encoded Shell Pipeline
id: 9f41c8a2-7b31-4c9a-90e1-0a3b14d2e110
status: production
level: critical
logsource:
  category: process_creation
  product: linux
detection:
  parent_web:
    ParentImage|endswith:
      - '/nginx'
      - '/apache2'
      - '/node'
  child_shell:
    Image|endswith:
      - '/sh'
      - '/bash'
    CommandLine|contains:
      - 'base64 -d'
      - 'curl '
  condition: parent_web and child_shell`,
  },
  {
    id: 'sig-02',
    format: 'Sigma',
    title: 'Cloud IAM Policy Attachment Granting Administrative Wildcards',
    severity: 'High',
    mitreId: 'T1098',
    tactic: 'Privilege Escalation',
    logSource: 'AWS CloudTrail / Identity Audit',
    description:
      'Alerts when an identity attaches an overly permissive wildcard policy outside an approved change-control automation role.',
    code: `title: Cloud IAM Wildcard Privilege Escalation
id: 4d8a71e0-1b2c-4c3d-8f99-112233445566
status: production
level: high
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventName:
      - 'AttachUserPolicy'
      - 'AttachRolePolicy'
      - 'PutRolePolicy'
    requestParameters.policyArn|contains: 'AdministratorAccess'
  filter_ci:
    userIdentity.arn|contains: 'terraform-release-automation'
  condition: selection and not filter_ci`,
  },
  {
    id: 'sig-03',
    format: 'Sigma',
    title: 'Anomalous Impossible-Travel OAuth Token Replay',
    severity: 'High',
    mitreId: 'T1550.001',
    tactic: 'Defense Evasion',
    logSource: 'IdP / Enterprise SSO Logs',
    description:
      'Correlates refresh token usage from two distinct autonomous systems within 15 minutes when device posture attestation fails.',
    code: `title: Session Token Replay Across Autonomous Systems
id: 7a11f4c9-5d2e-4f1a-a8e2-991029384756
status: stable
level: high
logsource:
  category: authentication
  product: identity_provider
detection:
  selection:
    event.action: 'token_refresh'
    device.managed: false
    risk.impossible_travel: true
  condition: selection`,
  },
  {
    id: 'yara-01',
    format: 'YARA',
    title: 'Suspicious Webshell Eval & Obfuscated Loader Pattern',
    severity: 'Critical',
    mitreId: 'T1505.003',
    tactic: 'Persistence',
    logSource: 'File Integrity Monitoring / Artifact Scanner',
    description:
      'Identifies common obfuscated server-side script loaders combining base64 decoding with dynamic runtime evaluation in web root directories.',
    code: `rule ALX_Suspicious_Webshell_Loader {
  meta:
    author = "ALX Security Threat Research"
    severity = "critical"
    mitre_attack = "T1505.003"
    description = "Detects obfuscated dynamic execution patterns in web roots"
  strings:
    $s1 = "base64_decode(" ascii nocase
    $s2 = "gzinflate(" ascii nocase
    $s3 = "eval(" ascii nocase
    $s4 = "child_process" ascii
  condition:
    filesize < 250KB and (($s1 and $s3) or ($s2 and $s3) or ($s1 and $s4))
}`,
  },
  {
    id: 'yara-02',
    format: 'YARA',
    title: 'Credential Dump Utility String Artifacts in Memory Image',
    severity: 'High',
    mitreId: 'T1003',
    tactic: 'Credential Access',
    logSource: 'EDR Memory Scan / Volatility',
    description:
      'Flags defensive forensic signatures associated with unauthorized LSASS memory access tools during incident triage.',
    code: `rule ALX_Credential_Access_Memory_Artifact {
  meta:
    author = "ALX Security Forensics"
    severity = "high"
    mitre_attack = "T1003.001"
  strings:
    $a1 = "sekurlsa" ascii wide nocase
    $a2 = "lsass.exe" ascii wide nocase
    $a3 = "MiniDumpWriteDump" ascii
  condition:
    2 of them
}`,
  },
  {
    id: 'yara-03',
    format: 'YARA',
    title: 'Unauthorized Crypto-Mining Pool Stratum Configuration',
    severity: 'Medium',
    mitreId: 'T1496',
    tactic: 'Impact',
    logSource: 'Container Image / Runtime Scanner',
    description:
      'Detects Stratum protocol pool strings inside compromised container images or unauthorized CI build artifacts.',
    code: `rule ALX_Container_Cryptominer_Stratum {
  meta:
    author = "ALX Cloud Defense"
    severity = "medium"
    mitre_attack = "T1496"
  strings:
    $p1 = "stratum+tcp://" ascii
    $p2 = "stratum+ssl://" ascii
    $p3 = "mining.subscribe" ascii
    $p4 = "randomx" ascii nocase
  condition:
    ($p1 or $p2) and ($p3 or $p4)
}`,
  },
];

export const MITRE_NAVIGATOR_MATRIX: MitreNavigatorTactic[] = [
  {
    tactic: 'Initial Access',
    id: 'TA0001',
    techniques: [
      {id: 'T1190', name: 'Public-Facing App Vulnerability', coverage: 'Automated', detections: 14},
      {id: 'T1566', name: 'Phishing & Spearphishing', coverage: 'Automated', detections: 19},
      {id: 'T1078', name: 'Valid Cloud/Domain Accounts', coverage: 'Automated', detections: 11},
    ],
  },
  {
    tactic: 'Execution',
    id: 'TA0002',
    techniques: [
      {id: 'T1059', name: 'Command & Scripting Interpreter', coverage: 'Automated', detections: 22},
      {id: 'T1609', name: 'Container Admin Command', coverage: 'Monitored', detections: 6},
      {id: 'T1053', name: 'Scheduled Task / Cron Job', coverage: 'Automated', detections: 9},
    ],
  },
  {
    tactic: 'Persistence',
    id: 'TA0003',
    techniques: [
      {id: 'T1098', name: 'Account Manipulation', coverage: 'Automated', detections: 12},
      {id: 'T1505', name: 'Server Software Component', coverage: 'Monitored', detections: 7},
      {id: 'T1547', name: 'Boot or Logon Autostart', coverage: 'Automated', detections: 10},
    ],
  },
  {
    tactic: 'Privilege Escalation',
    id: 'TA0004',
    techniques: [
      {id: 'T1548', name: 'Abuse Elevation Control', coverage: 'Automated', detections: 8},
      {id: 'T1611', name: 'Escape to Host Container', coverage: 'Monitored', detections: 5},
      {id: 'T1068', name: 'Exploitation for PrivEsc', coverage: 'Planned', detections: 3},
    ],
  },
  {
    tactic: 'Defense Evasion',
    id: 'TA0005',
    techniques: [
      {id: 'T1562', name: 'Impair Defenses / Logging', coverage: 'Automated', detections: 13},
      {id: 'T1070', name: 'Indicator Removal', coverage: 'Monitored', detections: 8},
      {id: 'T1550', name: 'Alternate Auth Material', coverage: 'Automated', detections: 9},
    ],
  },
  {
    tactic: 'Credential Access',
    id: 'TA0006',
    techniques: [
      {id: 'T1003', name: 'OS Credential Dumping', coverage: 'Automated', detections: 16},
      {id: 'T1552', name: 'Unsecured Credentials', coverage: 'Automated', detections: 11},
      {id: 'T1110', name: 'Credential Stuffing / Spray', coverage: 'Automated', detections: 15},
    ],
  },
  {
    tactic: 'Lateral Movement',
    id: 'TA0008',
    techniques: [
      {id: 'T1021', name: 'Remote Services (SSH/RDP/SMB)', coverage: 'Automated', detections: 12},
      {id: 'T1563', name: 'Remote Service Session Hijack', coverage: 'Monitored', detections: 4},
      {id: 'T1210', name: 'Exploitation of Remote Service', coverage: 'Monitored', detections: 6},
    ],
  },
  {
    tactic: 'Exfiltration & Impact',
    id: 'TA0010',
    techniques: [
      {id: 'T1567', name: 'Exfiltration Over Web Service', coverage: 'Monitored', detections: 7},
      {id: 'T1486', name: 'Data Encrypted for Impact', coverage: 'Automated', detections: 18},
      {id: 'T1496', name: 'Resource Hijacking', coverage: 'Automated', detections: 9},
    ],
  },
];

export const HUNTING_QUERIES: HuntingQuery[] = [
  {
    id: 'hunt-01',
    title: 'Rare Outbound High-Volume TLS Beacons',
    platform: 'KQL',
    tactic: 'Command & Control',
    hypothesis: 'Identify internal hosts communicating periodically with newly registered domains over non-standard ports.',
    query: `DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemotePort !in (80, 443, 53)
| summarize ConnCount = count(), DistinctDays = dcount(bin(Timestamp, 1h)), BytesOut = sum(SentBytes) by DeviceName, RemoteIP, RemotePort
| where ConnCount > 30 and DistinctDays >= 6
| sort by BytesOut desc`,
  },
  {
    id: 'hunt-02',
    title: 'Cloud Storage Bucket Public ACL Drift',
    platform: 'Splunk SPL',
    tactic: 'Exfiltration',
    hypothesis: 'Surface any production object storage bucket modified to allow public anonymous reads.',
    query: `index=cloud_audit (eventName="PutBucketAcl" OR eventName="PutBucketPolicy")
| search "AllUsers" OR "AuthenticatedUsers" OR "Principal\":\"*\""
| stats count values(userIdentity.arn) as actors by requestParameters.bucketName, sourceIPAddress
| sort - count`,
  },
  {
    id: 'hunt-03',
    title: 'Suspicious Kubernetes ServiceAccount Token Read',
    platform: 'Elastic EQL',
    tactic: 'Credential Access',
    hypothesis: 'Detect container processes accessing the projected Kubernetes service account token outside standard kube client binaries.',
    query: `file where event.type == "access" and
  file.path == "/var/run/secrets/kubernetes.io/serviceaccount/token" and
  not process.name in ("kube-proxy", "coredns", "envoy", "cilium-agent")`,
  },
];

export const IOC_DATABASE: IocEntry[] = [
  {
    id: 'ioc-1',
    indicator: '198.51.100.42',
    type: 'IPv4',
    confidence: 96,
    severity: 'Critical',
    family: 'Edge-VPN Credential Spray Cluster',
    firstSeen: '2026-12-08',
    mitre: 'T1110.003',
    recommendation: 'Block at perimeter WAF/edge firewall and audit recent SSO lockouts.',
  },
  {
    id: 'ioc-2',
    indicator: 'telemetry-sync-cdn.example-invalid.net',
    type: 'Domain',
    confidence: 92,
    severity: 'High',
    family: 'Stealer C2 Staging Domain (Documentation Sample)',
    firstSeen: '2026-12-10',
    mitre: 'T1071.001',
    recommendation: 'Sinkhole in enterprise DNS resolver and hunt passive DNS logs.',
  },
  {
    id: 'ioc-3',
    indicator: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    type: 'SHA-256',
    confidence: 88,
    severity: 'High',
    family: 'Reference Empty-File Digest (Test Verification Hash)',
    firstSeen: '2026-12-11',
    mitre: 'T1027',
    recommendation: 'Use as baseline verification digest when testing EDR hash-matching pipelines.',
  },
  {
    id: 'ioc-4',
    indicator: '203.0.113.88',
    type: 'IPv4',
    confidence: 84,
    severity: 'Medium',
    family: 'Automated Exposed Docker API Scanner',
    firstSeen: '2026-12-12',
    mitre: 'T1595',
    recommendation: 'Verify Docker daemons are never bound to unauthenticated TCP port 2375.',
  },
];

export const CWE_DATABASE: CweEntry[] = [
  {
    id: 'CWE-89',
    name: 'Improper Neutralization of Special Elements used in an SQL Command',
    category: 'Injection',
    prevalence: 'OWASP #3 · Top 25 #3',
    summary: 'Occurs when untrusted input is concatenated directly into SQL queries instead of bound parameters.',
    mitigation: 'Enforce parameterized queries, ORM typed bindings, and least-privilege DB roles.',
  },
  {
    id: 'CWE-79',
    name: 'Improper Neutralization of Input During Web Page Generation (XSS)',
    category: 'Client-Side Injection',
    prevalence: 'OWASP #3 · Top 25 #1',
    summary: 'Untrusted data rendered into DOM sinks without contextual escaping allows arbitrary script execution.',
    mitigation: 'Use framework text bindings, strict Content-Security-Policy with nonces, and DOMPurify when HTML is mandatory.',
  },
  {
    id: 'CWE-918',
    name: 'Server-Side Request Forgery (SSRF)',
    category: 'Access & Network Boundary',
    prevalence: 'OWASP #10',
    summary: 'Backend services fetch user-supplied URLs without restricting internal RFC 1918 or cloud metadata endpoints.',
    mitigation: 'Enforce strict host allowlists, disable redirects, require IMDSv2, and block private/loopback CIDRs post-DNS resolution.',
  },
  {
    id: 'CWE-287',
    name: 'Improper Authentication',
    category: 'Identity & Access',
    prevalence: 'OWASP #7 · Top 25 #13',
    summary: 'Missing token signature checks, weak credential storage, or bypassable session validation.',
    mitigation: 'Require phishing-resistant FIDO2/Passkeys, asymmetric JWT verification, and short-lived rotating tokens.',
  },
  {
    id: 'CWE-787',
    name: 'Out-of-Bounds Write',
    category: 'Memory Safety',
    prevalence: 'Top 25 #2',
    summary: 'Writing past allocated buffer boundaries in C/C++ leads to memory corruption or arbitrary code execution.',
    mitigation: 'Adopt memory-safe languages (Rust/Go), enable ASLR/DEP/CFI, and run AddressSanitizer in CI.',
  },
  {
    id: 'CWE-862',
    name: 'Missing Authorization',
    category: 'Broken Access Control',
    prevalence: 'OWASP #1 · Top 25 #9',
    summary: 'Endpoints verify authentication but omit object-level ownership or role checks (IDOR/BOLA).',
    mitigation: 'Centralize server-side policy enforcement (RBAC/ABAC) and verify resource ownership on every query.',
  },
];

export const CAPEC_DATABASE: CapecEntry[] = [
  {
    id: 'CAPEC-66',
    name: 'SQL Injection',
    likelihood: 'High',
    severity: 'Very High',
    relatedCwe: 'CWE-89',
    summary: 'Adversaries manipulate data-layer syntax via untrusted query inputs to read or alter unauthorized records.',
    defense: 'Strict prepared statements, schema input validation, and database activity monitoring.',
  },
  {
    id: 'CAPEC-115',
    name: 'Authentication Bypass via Token Forgery',
    likelihood: 'Medium',
    severity: 'Very High',
    relatedCwe: 'CWE-287',
    summary: 'Exploiting weak signature verification, algorithm confusion, or leaked signing secrets to impersonate sessions.',
    defense: 'Pin cryptographic algorithms server-side, rotate JWKS keys, and bind sessions to device signals.',
  },
  {
    id: 'CAPEC-664',
    name: 'Server Side Request Forgery',
    likelihood: 'High',
    severity: 'High',
    relatedCwe: 'CWE-918',
    summary: 'Abusing server-side HTTP fetchers to probe internal services or retrieve cloud instance credentials.',
    defense: 'Dedicated egress proxies with explicit domain allowlists and IMDSv2 enforcement.',
  },
  {
    id: 'CAPEC-63',
    name: 'Cross-Site Scripting (XSS)',
    likelihood: 'High',
    severity: 'High',
    relatedCwe: 'CWE-79',
    summary: 'Injecting malicious script context into web views to steal tokens or execute unauthorized user actions.',
    defense: 'Context-aware output encoding, HttpOnly cookies, and strict CSP directives.',
  },
  {
    id: 'CAPEC-163',
    name: 'Spear Phishing & Identity Lure',
    likelihood: 'High',
    severity: 'High',
    relatedCwe: 'CWE-287',
    summary: 'Targeted social engineering using lookalike domains and reverse-proxy credential harvesting.',
    defense: 'FIDO2 hardware keys/passkeys (origin-bound), DMARC reject policy, and continuous user awareness.',
  },
];

export const MALWARE_FAMILIES: MalwareFamily[] = [
  {
    id: 'mal-1',
    name: 'Lumma Information Stealer (Defensive Profile)',
    type: 'Infostealer',
    platform: 'Windows',
    firstObserved: '2022',
    tactics: ['Initial Access', 'Credential Access', 'Exfiltration'],
    detectionFocus: 'Monitor browser credential database reads by unsigned binaries and suspicious PowerShell clipboard lures.',
    mitigation: 'Enforce Application Control (WDAC), disable unsigned script execution, and require hardware-backed passkeys.',
  },
  {
    id: 'mal-2',
    name: 'Mirai IoT Botnet Variants',
    type: 'Botnet / DDoS',
    platform: 'Linux / Embedded',
    firstObserved: '2016',
    tactics: ['Initial Access', 'Execution', 'Impact'],
    detectionFocus: 'Detect Telnet/SSH default credential scanning and anomalous outbound volumetric UDP/SYN floods.',
    mitigation: 'Segment IoT VLANs, disable unused management interfaces, and automate firmware patching.',
  },
  {
    id: 'mal-3',
    name: 'Cross-Platform Cloud Cryptominer',
    type: 'Resource Hijacking',
    platform: 'Linux / Kubernetes',
    firstObserved: '2023',
    tactics: ['Initial Access', 'Persistence', 'Impact'],
    detectionFocus: 'Watch for sudden CPU throttling, Stratum outbound traffic, and unexpected privileged pod creation.',
    mitigation: 'Enforce Pod Security Standards (Restricted), admission image signing, and egress network policies.',
  },
];

export const RANSOMWARE_TRACKER: RansomwareGroup[] = [
  {
    id: 'rw-1',
    name: 'LockBit Remnant Affiliates',
    status: 'Disrupted',
    targetSectors: ['Manufacturing', 'Healthcare', 'Logistics'],
    initialAccess: 'Unpatched edge appliances & compromised RDP/VPN credentials',
    encryptionNotes: 'Fast multi-threaded encryption paired with double-extortion exfiltration.',
    defensePriority: 'Patch CISA KEV edge devices within 48h, enforce MFA on all remote access, keep offline immutable backups.',
  },
  {
    id: 'rw-2',
    name: 'RansomHub Ecosystem',
    status: 'Active',
    targetSectors: ['Financial Services', 'Energy', 'Technology'],
    initialAccess: 'Valid stolen accounts, phishing, and known ESXi/VPN vulnerabilities',
    encryptionNotes: 'Cross-platform Go/C++ encryptors targeting Windows, Linux, and VMware ESXi hypervisors.',
    defensePriority: 'Harden ESXi SSH/AD integration, monitor mass shadow copy deletion, and test bare-metal recovery drills.',
  },
  {
    id: 'rw-3',
    name: 'Akira Operations',
    status: 'Active',
    targetSectors: ['Education', 'Enterprise SaaS', 'Professional Services'],
    initialAccess: 'Single-factor VPN endpoints and exposed network management appliances',
    encryptionNotes: 'Rapid lateral movement via legitimate admin tools followed by partial-file encryption.',
    defensePriority: 'Eliminate single-factor VPNs, deploy EDR behavioral rollback, and restrict east-west SMB.',
  },
];

export const PATCH_MANAGEMENT_ITEMS: PatchTrackingItem[] = [
  {
    id: 'patch-1',
    vendor: 'Edge Gateway Appliance',
    product: 'Perimeter SSL VPN 14.x',
    cve: 'CVE-2026-21409',
    severity: 'Critical',
    releaseDate: '2026-12-09',
    slaTarget: '48 Hours (CISA KEV)',
    fleetCoverage: 96,
    status: 'Rolling Out',
  },
  {
    id: 'patch-2',
    vendor: 'Kubernetes Upstream',
    product: 'Ingress-NGINX Controller',
    cve: 'CVE-2026-19842',
    severity: 'High',
    releaseDate: '2026-12-06',
    slaTarget: '7 Days',
    fleetCoverage: 100,
    status: 'Deployed',
  },
  {
    id: 'patch-3',
    vendor: 'OpenSSL Project',
    product: 'OpenSSL 3.3 TLS Library',
    cve: 'CVE-2026-18410',
    severity: 'High',
    releaseDate: '2026-12-03',
    slaTarget: '14 Days',
    fleetCoverage: 88,
    status: 'Rolling Out',
  },
  {
    id: 'patch-4',
    vendor: 'Enterprise Linux',
    product: 'Kernel eBPF Verifier Update',
    cve: 'CVE-2026-17205',
    severity: 'Medium',
    releaseDate: '2026-12-01',
    slaTarget: '30 Days',
    fleetCoverage: 74,
    status: 'Scheduled',
  },
];

export const CYBER_NEWS_FEED: CyberNewsItem[] = [
  {
    id: 'news-1',
    title: 'CISA Adds Edge VPN Authentication Bypass to Known Exploited Vulnerabilities Catalog',
    category: 'Gov Security Alerts',
    date: '2026-12-14',
    source: 'CISA KEV Advisory',
    severity: 'Critical',
    summary: 'Federal agencies and critical infrastructure operators are directed to remediate edge gateway authentication flaws before the 72-hour compliance deadline.',
    takeaway: 'Audit all perimeter appliances, rotate active session tokens, and enable phishing-resistant MFA.',
  },
  {
    id: 'news-2',
    title: 'NIST Publishes Updated Guidance on Securing Agentic AI Tool Boundaries',
    category: 'AI Security News',
    date: '2026-12-13',
    source: 'NIST AI RMF Working Group',
    severity: 'Advisory',
    summary: 'New defensive benchmarks emphasize least-privilege tool execution, deterministic schema validation, and indirect prompt-injection telemetry for enterprise LLM agents.',
    takeaway: 'Enforce strict server-side authorization checks independent of LLM decision outputs.',
  },
  {
    id: 'news-3',
    title: 'Critical Supply-Chain Hardening: Mandatory Sigstore Cosign Verification in CI/CD',
    category: 'Open Source Security',
    date: '2026-12-12',
    source: 'OpenSSF Security Bulletin',
    severity: 'High',
    summary: 'Major package registries expand trusted publishing via OIDC short-lived tokens, eliminating long-lived static release secrets across open-source ecosystems.',
    takeaway: 'Migrate build pipelines to OIDC federation and require CycloneDX SBOM attestation on releases.',
  },
  {
    id: 'news-4',
    title: 'CVE-2026-21409 Root-Cause Analysis: Session Parsing Desynchronization',
    category: 'Latest CVEs',
    date: '2026-12-11',
    source: 'ALX Threat Research',
    severity: 'Critical',
    summary: 'Deep dive into how proxy header normalization discrepancies created an authorization bypass across reverse-proxied management interfaces.',
    takeaway: 'Upgrade affected gateway firmware and validate header stripping at the edge layer.',
  },
  {
    id: 'news-5',
    title: 'Quarterly Enterprise Ransomware Trends: Hypervisor Hardening Cuts Blast Radius by 68%',
    category: 'Threat Reports',
    date: '2026-12-10',
    source: 'Global SOC Telemetry Report',
    severity: 'High',
    summary: 'Organizations isolating virtualization management planes and enforcing immutable backups experienced dramatically faster recovery and zero ransom payments.',
    takeaway: 'Decouple hypervisor management from corporate Active Directory domains.',
  },
  {
    id: 'news-6',
    title: 'Major Cloud Providers Expand Default IMDSv2 & Short-Lived Workload Identity Federation',
    category: 'Vendor Advisories',
    date: '2026-12-09',
    source: 'Cloud Security Consortium',
    severity: 'Advisory',
    summary: 'Updated instance metadata policies mitigate SSRF credential theft across compute clusters without requiring application code rewrites.',
    takeaway: 'Enforce IMDSv2 via organization-wide Service Control Policies (SCPs).',
  },
  {
    id: 'news-7',
    title: 'December Cumulative Security Patch Bundle Addresses 62 Kernel & Browser Issues',
    category: 'Patch Updates',
    date: '2026-12-08',
    source: 'Enterprise Patch Digest',
    severity: 'High',
    summary: 'Includes urgent sandbox escape patches for Chromium-based engines and privilege-escalation fixes in enterprise virtualization drivers.',
    takeaway: 'Prioritize browser auto-updates on analyst workstations and edge jump hosts.',
  },
  {
    id: 'news-8',
    title: 'Coordinated Disclosure Rewards $125K for Zero-Click OAuth State Confusion Research',
    category: 'Bug Bounty News',
    date: '2026-12-07',
    source: 'Responsible Disclosure Wire',
    severity: 'Advisory',
    summary: 'Independent researchers demonstrated how missing PKCE verifier enforcement could allow authorization code interception on misconfigured mobile redirect URIs.',
    takeaway: 'Enforce PKCE (S256) and exact redirect URI matching on every OAuth 2.1 client.',
  },
  {
    id: 'news-9',
    title: 'Memory-Safe Systems Telemetry: Rust eBPF Probes Cut SOC Agent Overhead by 41%',
    category: 'Security Research',
    date: '2026-12-06',
    source: 'ALX Systems Research Lab',
    severity: 'Advisory',
    summary: 'Replacing legacy kernel modules with verified eBPF probes written in Rust improves both kernel stability and syscall visibility at 100 Gbps scale.',
    takeaway: 'Evaluate eBPF-native runtime security sensors for modern Linux container fleets.',
  },
];
