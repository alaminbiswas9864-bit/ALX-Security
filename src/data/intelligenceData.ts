export interface ThreatAdvisory {
  id: string;
  cveId: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  cvss: number;
  epss: string;
  category:
    | 'CISA KEV'
    | 'Zero-Day Advisory'
    | 'Patch Tuesday'
    | 'Vendor Advisory'
    | 'APT Activity'
    | 'Ransomware Trend'
    | 'Phishing Campaign'
    | 'Government Alert';
  vendor: string;
  published: string;
  mitreRef: string;
  cisaKev: boolean;
  summary: string;
  defensiveMitigation: string;
  detectionGuidance: string;
}

export const THREAT_ADVISORIES: ThreatAdvisory[] = [
  {
    id: 'adv-1',
    cveId: 'CVE-2026-21408',
    title: 'Edge VPN Gateway Pre-Authentication Session Deserialization',
    severity: 'Critical',
    cvss: 9.8,
    epss: '94.2%',
    category: 'CISA KEV',
    vendor: 'Enterprise Edge Appliances',
    published: '2026-12-11',
    mitreRef: 'T1190 · Initial Access',
    cisaKev: true,
    summary:
      'Improper input boundary validation in SSL-VPN portal session handlers enables remote unauthenticated code execution on unpatched perimeter appliances.',
    defensiveMitigation:
      'Apply vendor emergency hotfix immediately, restrict management interfaces to private out-of-band VLANs, and rotate appliance session keys.',
    detectionGuidance:
      'Monitor appliance syslog for unexpected child shell spawns, sudden outbound connections from gateway IPs, and anomalous config exports.',
  },
  {
    id: 'adv-2',
    cveId: 'CVE-2026-19842',
    title: 'Enterprise Identity Broker SAML Signature Wrapping Flaw',
    severity: 'Critical',
    cvss: 9.6,
    epss: '88.5%',
    category: 'Zero-Day Advisory',
    vendor: 'Federated SSO Platforms',
    published: '2026-12-09',
    mitreRef: 'T1606.002 · SAML Tokens',
    cisaKev: true,
    summary:
      'XML canonicalization mismatch allows malformed multi-assertion SAML responses to bypass strict issuer validation in legacy federation adapters.',
    defensiveMitigation:
      'Upgrade XML security libraries, enforce strict single-assertion schema validation, and enable phishing-resistant FIDO2/WebAuthn step-up verification.',
    detectionGuidance:
      'Alert on SAML assertions lacking matching IdP audit records, impossible travel sign-ins, and unexpected privileged role elevation.',
  },
  {
    id: 'adv-3',
    cveId: 'CVE-2026-18411',
    title: 'Patch Tuesday: Windows Kernel CLFS Privilege Escalation',
    severity: 'High',
    cvss: 8.4,
    epss: '61.7%',
    category: 'Patch Tuesday',
    vendor: 'Microsoft Windows',
    published: '2026-12-08',
    mitreRef: 'T1068 · Privilege Escalation',
    cisaKev: true,
    summary:
      'Heap-based buffer boundary condition in Common Log File System driver permits local authenticated processes to elevate privileges to SYSTEM.',
    defensiveMitigation:
      'Deploy December Patch Tuesday cumulative updates across endpoints and servers; enforce HVCI (Memory Integrity) and Credential Guard.',
    detectionGuidance:
      'Hunt EDR telemetry for unsigned binaries manipulating .blf log files followed by SYSTEM token duplication events.',
  },
  {
    id: 'adv-4',
    cveId: 'CVE-2026-17290',
    title: 'Kubernetes Ingress Controller Annotation Injection',
    severity: 'High',
    cvss: 8.8,
    epss: '47.3%',
    category: 'Vendor Advisory',
    vendor: 'Cloud Native Ingress',
    published: '2026-12-05',
    mitreRef: 'T1610 · Deploy Container',
    cisaKev: false,
    summary:
      'Insufficient sanitization of custom ingress annotations allows authorized namespace editors to inject unintended upstream proxy directives.',
    defensiveMitigation:
      'Disable risky snippet annotations via controller configuration, upgrade ingress controllers, and enforce OPA Gatekeeper / Kyverno policies.',
    detectionGuidance:
      'Audit Kubernetes API server logs for Ingress mutations containing unexpected configuration directives or cross-namespace secret references.',
  },
  {
    id: 'adv-5',
    cveId: 'ADVISORY-APT-2026-12',
    title: 'Living-off-the-Land Router & Edge Telemetry Evasion Activity',
    severity: 'Critical',
    cvss: 9.1,
    epss: 'N/A',
    category: 'APT Activity',
    vendor: 'Multi-Vendor Network Edge',
    published: '2026-12-03',
    mitreRef: 'T1090.003 · Multi-hop Proxy',
    cisaKev: false,
    summary:
      'State-sponsored operators increasingly target end-of-life SOHO and edge routers to build covert operational relay boxes blending with normal traffic.',
    defensiveMitigation:
      'Retire end-of-life network hardware, disable WAN administration, enforce signed firmware verification, and centralize NetFlow telemetry.',
    detectionGuidance:
      'Baseline normal ingress/egress flows on perimeter devices and alert on unexpected SOCKS/TLS relay traffic from edge infrastructure.',
  },
  {
    id: 'adv-6',
    cveId: 'TREND-RANSOM-2026-Q4',
    title: 'Ransomware Shift Toward Hypervisor & Cloud Snapshot Targeting',
    severity: 'High',
    cvss: 8.6,
    epss: 'N/A',
    category: 'Ransomware Trend',
    vendor: 'Virtualization & Cloud Storage',
    published: '2026-11-29',
    mitreRef: 'T1490 · Inhibit System Recovery',
    cisaKev: false,
    summary:
      'Financially motivated intrusion groups prioritize compromising backup consoles and hypervisor SSH interfaces before deploying encryption.',
    defensiveMitigation:
      'Enforce immutable Object Lock backups in isolated accounts, disable ESXi SSH by default, and require hardware MFA for backup deletion.',
    detectionGuidance:
      'Create high-priority SIEM alerts for mass snapshot deletion API calls, backup policy changes, and hypervisor shell enablement.',
  },
  {
    id: 'adv-7',
    cveId: 'TREND-PHISH-2026-11',
    title: 'AiTM OAuth Device-Code Phishing Targeting Cloud Workspaces',
    severity: 'High',
    cvss: 8.1,
    epss: 'N/A',
    category: 'Phishing Campaign',
    vendor: 'Enterprise Identity Providers',
    published: '2026-11-26',
    mitreRef: 'T1528 · Steal Application Token',
    cisaKev: false,
    summary:
      'Social engineering campaigns abuse OAuth 2.0 device authorization flows to obtain valid refresh tokens without capturing raw user passwords.',
    defensiveMitigation:
      'Block OAuth device-code flow via Conditional Access where unneeded, enforce compliant managed devices, and deploy FIDO2 security keys.',
    detectionGuidance:
      'Monitor identity logs for device-code grants originating from non-corporate ASNs or followed by rapid mailbox rule creation.',
  },
  {
    id: 'adv-8',
    cveId: 'CISA-AA26-318A',
    title: 'Joint Advisory: Hardening CI/CD Runners & Package Registries',
    severity: 'Medium',
    cvss: 7.4,
    epss: '31.4%',
    category: 'Government Alert',
    vendor: 'Software Supply Chain',
    published: '2026-11-20',
    mitreRef: 'T1195.002 · Supply Chain',
    cisaKev: false,
    summary:
      'Joint defensive guidance addressing ephemeral build runner isolation, pinned GitHub Action commit SHAs, and cryptographic artifact provenance.',
    defensiveMitigation:
      'Replace mutable tag references with full commit SHAs, use OIDC short-lived cloud tokens instead of static secrets, and verify SLSA provenance.',
    detectionGuidance:
      'Track anomalous outbound network egress during CI builds and alert on unexpected workflow YAML modifications.',
  },
];

export interface ResearchFramework {
  id: string;
  title: string;
  domain: 'Frameworks' | 'Architecture' | 'Operations' | 'White Papers';
  code: string;
  summary: string;
  keyPillars: string[];
  practicalApplication: string;
  referenceUrl: string;
}

export const RESEARCH_FRAMEWORKS: ResearchFramework[] = [
  {
    id: 'res-owasp',
    title: 'OWASP Top 10 & API Security Top 10',
    domain: 'Frameworks',
    code: 'OWASP 2021 / API 2023',
    summary:
      'Global consensus taxonomy of the most impactful web and API security risks, including Broken Access Control, Cryptographic Failures, Injection, and SSRF.',
    keyPillars: [
      'A01 Broken Access Control & BOLA',
      'A02 Cryptographic Failures & Key Hygiene',
      'A03 Injection & Parameterized Boundaries',
      'A10 Server-Side Request Forgery (SSRF)',
    ],
    practicalApplication:
      'Embed OWASP ASVS checklists into PR review templates, automated SAST/DAST gates, and threat modeling workshops.',
    referenceUrl: 'https://owasp.org/www-project-top-ten/',
  },
  {
    id: 'res-mitre',
    title: 'MITRE ATT&CK Enterprise Matrix',
    domain: 'Frameworks',
    code: 'ATT&CK v16',
    summary:
      'Adversarial tactics, techniques, and common knowledge base derived from real-world intrusion observations for detection engineering and gap analysis.',
    keyPillars: [
      '14 Enterprise Tactics from Reconnaissance to Impact',
      'Data Source & Telemetry Mapping',
      'Detection Engineering & Sigma Coverage',
      'Purple-Team Control Validation',
    ],
    practicalApplication:
      'Map every SIEM correlation rule and EDR alert to ATT&CK technique IDs to expose blind spots across endpoints, identity, and cloud.',
    referenceUrl: 'https://attack.mitre.org/',
  },
  {
    id: 'res-nist',
    title: 'NIST Cybersecurity Framework (CSF 2.0)',
    domain: 'Frameworks',
    code: 'NIST CSF 2.0',
    summary:
      'Executive and operational risk management framework organized around six continuous functions: Govern, Identify, Protect, Detect, Respond, and Recover.',
    keyPillars: [
      'Govern: Organizational Risk & Supply-Chain Strategy',
      'Identify & Protect: Asset Inventory & Zero-Trust Controls',
      'Detect & Respond: Continuous Telemetry & Containment',
      'Recover: Immutable Backups & Resilience Drills',
    ],
    practicalApplication:
      'Measure organizational security maturity quarterly and communicate concrete control coverage to executive boards.',
    referenceUrl: 'https://www.nist.gov/cyberframework',
  },
  {
    id: 'res-cwe-capec',
    title: 'CWE Top 25, CAPEC & CVE Taxonomy',
    domain: 'Frameworks',
    code: 'CWE · CAPEC · CVE',
    summary:
      'Interconnected vulnerability standards linking concrete software flaws (CVE) to root-cause weakness classes (CWE) and structured attack patterns (CAPEC).',
    keyPillars: [
      'CVE: Standardized Public Vulnerability Identifiers',
      'CWE: Underlying Software & Hardware Weakness Classes',
      'CAPEC: Structured Adversarial Pattern Modeling',
      'EPSS & KEV: Risk-Driven Remediation Scoring',
    ],
    practicalApplication:
      'Cluster recurring CWE classes from internal code audits to eliminate entire categories of flaws via safe engineering libraries.',
    referenceUrl: 'https://cwe.mitre.org/',
  },
  {
    id: 'res-zero-trust',
    title: 'Zero-Trust & Cloud Security Architecture',
    domain: 'Architecture',
    code: 'NIST SP 800-207',
    summary:
      'Architectural transition from implicit network trust to explicit per-request cryptographic verification across users, devices, and microservices.',
    keyPillars: [
      'Continuous Identity & Device Posture Evaluation',
      'Mutual TLS & Workload Identity Federation',
      'Micro-Segmented Egress & Ingress Policy',
      'Just-in-Time Privileged Access Management',
    ],
    practicalApplication:
      'Eliminate standing admin credentials and replace flat VPC subnets with identity-aware service policies.',
    referenceUrl: 'https://csrc.nist.gov/publications/detail/sp/800-207/final',
  },
  {
    id: 'res-secure-coding',
    title: 'Secure Coding & Memory Safety White Paper',
    domain: 'White Papers',
    code: 'ALX-WP-2026-04',
    summary:
      'Engineering standard for building resilient TypeScript, Go, Rust, and Python services with paved-road security primitives.',
    keyPillars: [
      'Parameterized Queries & Typed Schema Validation',
      'Memory-Safe Systems Programming Adoption',
      'Strict Content Security Policy & Output Encoding',
      'Automated Dependency & SBOM Verification',
    ],
    practicalApplication:
      'Replace ad-hoc developer security checks with centrally maintained, secure-by-default framework wrappers.',
    referenceUrl: 'https://cheatsheetseries.owasp.org/',
  },
  {
    id: 'res-purple-team',
    title: 'Red, Blue & Purple Team Operations Guide',
    domain: 'Operations',
    code: 'ALX-OPS-09',
    summary:
      'Collaborative methodology uniting authorized offensive emulation with defensive detection tuning to measurably shorten dwell time.',
    keyPillars: [
      'Red Team: Scoped Adversary Emulation',
      'Blue Team: SIEM/EDR Detection & Incident Containment',
      'Purple Team: Live Feedback Loop & Telemetry Verification',
      'Incident Response & Malware Triage Playbooks',
    ],
    practicalApplication:
      'Run bi-weekly atomic hypothesis tests in staging to verify every high-risk MITRE technique generates an actionable SOC alert.',
    referenceUrl: 'https://attack.mitre.org/',
  },
];

export interface KnowledgeProfile {
  id: string;
  name: string;
  category:
    | 'Historical Figures'
    | 'Ethical Researchers'
    | 'APT & Nation-State'
    | 'Hacktivist Movements';
  era: string;
  summary: string;
  timeline: Array<{year: string; event: string}>;
  knownTechniques: string[];
  mitreMapping: string[];
  detection: string;
  defense: string;
  relatedCves: string[];
  securityLesson: string;
}

export const HACKER_KNOWLEDGE_BASE: KnowledgeProfile[] = [
  {
    id: 'kb-morris',
    name: 'Robert Tappan Morris & The 1988 Internet Worm',
    category: 'Historical Figures',
    era: '1988 – Present',
    summary:
      'Creator of the 1988 Morris Worm—the first major self-propagating internet worm—which catalyzed the founding of CERT/CC and modern defensive engineering.',
    timeline: [
      {year: '1988', event: 'Morris Worm spreads across ~10% of ARPANET Unix hosts due to an unintended replication bug.'},
      {year: '1988', event: 'DARPA establishes CERT Coordination Center (CERT/CC) to formalize incident response.'},
      {year: '1999+', event: 'Becomes tenured computer science professor at MIT contributing to distributed systems.'},
    ],
    knownTechniques: ['Buffer overflow in fingerd', 'Sendmail debug mode abuse', 'Weak password dictionary reuse'],
    mitreMapping: ['T1210 · Exploitation of Remote Services', 'T1110 · Brute Force'],
    detection: 'Monitor unexpected process crashes, anomalous daemon child forks, and sudden lateral connection spikes.',
    defense: 'Disable legacy debug endpoints, apply bounds-checked memory safety, and enforce network segmentation.',
    relatedCves: ['Historical pre-CVE era (fingerd / sendmail)'],
    securityLesson: 'Software defaults and memory safety bugs scale exponentially across interconnected networks—giving birth to modern CERT incident response.',
  },
  {
    id: 'kb-kaminsky',
    name: 'Dan Kaminsky (Ethical DNS Researcher)',
    category: 'Ethical Researchers',
    era: '1979 – 2021',
    summary:
      'Pioneering ethical security researcher who discovered the 2008 global DNS cache poisoning vulnerability and coordinated a historic multi-vendor internet patch.',
    timeline: [
      {year: '2008', event: 'Discovered critical flaw in DNS transaction ID entropy allowing cache poisoning.'},
      {year: '2008', event: 'Orchestrated a confidential 6-month coordinated patch across Microsoft, Cisco, ISC, and ISPs.'},
      {year: '2010', event: 'Served as one of ICANN’s Trusted Community Representatives for DNSSEC root key signing.'},
    ],
    knownTechniques: ['Protocol cryptographic entropy analysis', 'Coordinated Vulnerability Disclosure (CVD)'],
    mitreMapping: ['Defensive Protocol Hardening · DNSSEC'],
    detection: 'Monitor recursive DNS resolvers for high-volume randomized subdomain NXDOMAIN floods.',
    defense: 'Enforce UDP source port randomization, DNSSEC cryptographic validation, and DNS-over-TLS/HTTPS.',
    relatedCves: ['CVE-2008-1447'],
    securityLesson: 'Responsible, coordinated disclosure across competing vendors can safeguard core internet infrastructure without public harm.',
  },
  {
    id: 'kb-moussouris',
    name: 'Katie Moussouris (Bug Bounty & ISO Pioneer)',
    category: 'Ethical Researchers',
    era: '2000s – Present',
    summary:
      'Architect of Microsoft’s first bug bounty programs, the DoD "Hack the Pentagon" initiative, and co-author of ISO/IEC 29147 vulnerability disclosure standards.',
    timeline: [
      {year: '2013', event: 'Launched Microsoft’s first bug bounty and mitigation bypass rewards.'},
      {year: '2014', event: 'Co-edited ISO/IEC 29147 & 30111 international vulnerability disclosure standards.'},
      {year: '2016', event: 'Advised the U.S. Department of Defense on "Hack the Pentagon", normalizing federal bug bounties.'},
    ],
    knownTechniques: ['Vulnerability Disclosure Policy (VDP) design', 'Safe-harbor legal frameworks'],
    mitreMapping: ['Governance · NIST CSF Govern & Identify'],
    detection: 'Establish dedicated security.txt intake channels and triage SLAs for incoming external reports.',
    defense: 'Operate transparent Safe Harbor policies that channel independent researcher findings straight to engineering remediation.',
    relatedCves: ['ISO/IEC 29147 · ISO/IEC 30111'],
    securityLesson: 'Structured bug bounties turn independent ethical curiosity into a proactive, scalable defense multiplier.',
  },
  {
    id: 'kb-apt29',
    name: 'APT29 (Midnight Blizzard / Cozy Bear)',
    category: 'APT & Nation-State',
    era: '2008 – Present',
    summary:
      'Highly patient, espionage-focused advanced persistent threat actor known for software supply-chain intrusions and cloud identity token abuse.',
    timeline: [
      {year: '2020', event: 'Linked to the SolarWinds Orion build-pipeline supply chain compromise.'},
      {year: '2023', event: 'Observed targeting enterprise OAuth applications and legacy test tenants.'},
      {year: '2024–2026', event: 'Continued focus on residential proxy infrastructure and cloud identity persistence.'},
    ],
    knownTechniques: ['Build pipeline supply-chain tampering', 'OAuth app permission abuse', 'Password spraying against legacy auth'],
    mitreMapping: ['T1195.002 · Supply Chain', 'T1098.003 · Cloud Account Manipulation', 'T1110.003 · Password Spraying'],
    detection: 'Audit new OAuth app consents, monitor Entra ID/Workspace legacy protocol sign-ins, and verify build artifact reproducibility.',
    defense: 'Disable legacy authentication globally, enforce phishing-resistant MFA, isolate build servers, and audit OAuth privileges.',
    relatedCves: ['CVE-2023-42793', 'CVE-2021-44228 (contextual)'],
    securityLesson: 'Modern enterprise perimeter defense begins with identity governance, non-production tenant hygiene, and verifiable CI/CD provenance.',
  },
  {
    id: 'kb-volt-typhoon',
    name: 'Volt Typhoon (Living-off-the-Land Study)',
    category: 'APT & Nation-State',
    era: '2021 – Present',
    summary:
      'State-sponsored cluster documented by CISA and Five Eyes advisories for avoiding custom malware in favor of built-in administrative tools (LOTL).',
    timeline: [
      {year: '2023', event: 'Joint CISA/NSA advisory exposed stealthy persistence targeting critical infrastructure edge appliances.'},
      {year: '2024', event: 'Extended analysis detailed operational relay boxes built from unpatched end-of-life routers.'},
      {year: '2025–2026', event: 'Reinforced industry shift toward behavioral telemetry over static antivirus signatures.'},
    ],
    knownTechniques: ['Edge appliance vulnerability exploitation', 'Native CLI administration abuse (wmic, netsh, PowerShell)', 'Credential harvesting from NTDS'],
    mitreMapping: ['T1190 · Public-Facing Apps', 'T1047 · WMI', 'T1003.003 · NTDS'],
    detection: 'Baseline legitimate admin tooling usage, centralize logs off-host, and alert on anomalous netsh portproxy or vssadmin commands.',
    defense: 'Patch perimeter VPN/firewall devices within 24 hours, retire EOL edge gear, and enforce tiered Active Directory administration.',
    relatedCves: ['CVE-2022-42475', 'CVE-2021-40539'],
    securityLesson: 'Signature-only antivirus cannot stop Living-off-the-Land intrusions; behavioral logging and rapid perimeter patching are indispensable.',
  },
  {
    id: 'kb-hacktivism',
    name: 'Modern Hacktivist DDoS & Defacement Collectives',
    category: 'Hacktivist Movements',
    era: '2010 – Present',
    summary:
      'Ideologically motivated decentralized collectives that typically rely on volumetric HTTP floods, exposed default credentials, and public defacements for visibility.',
    timeline: [
      {year: '2011', event: 'Early decentralized collectives popularized application-layer HTTP flood tooling.'},
      {year: '2022+', event: 'Resurgence of coordinated L7 DDoS campaigns targeting public portals and transit websites.'},
      {year: '2025–2026', event: 'Increased focus on unauthenticated ICS/OT dashboards exposed directly to the public internet.'},
    ],
    knownTechniques: ['Layer-7 HTTP/2 flood traffic', 'Exposed default credential scanning', 'Public CMS plugin misconfiguration abuse'],
    mitreMapping: ['T1498 · Network Denial of Service', 'T1491 · Defacement', 'T1078.001 · Default Accounts'],
    detection: 'Track sudden origin request surges, spikes in 4xx/5xx error ratios, and unauthorized file integrity changes on web roots.',
    defense: 'Front public properties with global Anycast WAF/DDoS mitigation, remove all OT/ICS interfaces from public IPs, and enforce MFA.',
    relatedCves: ['Common CMS & exposed HMI defaults'],
    securityLesson: 'Basic cyber hygiene—CDN/WAF protection, zero default passwords, and removing management panels from the public internet—neutralizes the vast majority of opportunistic campaigns.',
  },
];
