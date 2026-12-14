export interface ForensicsDomain {
  id: string;
  title: string;
  category: string;
  artifactSources: string[];
  keyTools: string[];
  checklist: string[];
  sampleCommand: string;
  analystGuidance: string;
}

export interface ForensicTimelineEvent {
  timestamp: string;
  source: string;
  artifact: string;
  severity: 'Critical' | 'High' | 'Info';
  detail: string;
}

export interface CloudSecurityModule {
  id: string;
  title: string;
  domain: 'Cloud Provider' | 'Containers & K8s' | 'DevSecOps & IaC' | 'Architecture';
  summary: string;
  controls: string[];
  policySnippet: string;
  compliance: string;
}

export interface SecureLangGuide {
  id: string;
  language: string;
  topRisks: string[];
  guidelines: string[];
  vulnerableExample: string;
  hardenedExample: string;
  sastTool: string;
}

export interface OsiLayerInfo {
  layer: number;
  name: string;
  pdu: string;
  protocols: string[];
  threats: string[];
  defenses: string[];
}

export interface AcademyPath2 {
  id: string;
  title: string;
  track: 'Foundation' | 'Offensive / AppSec' | 'Defensive / SOC' | 'Engineering & Cloud';
  level: 'Beginner' | 'Intermediate' | 'Advanced';
  modules: number;
  hours: number;
  xp: number;
  skills: string[];
  certAlignment: string;
}

export interface EnterpriseIntegration {
  id: string;
  name: string;
  category: 'Code & DevSecOps' | 'Ticketing & ChatOps' | 'SIEM & XDR' | 'Threat Intel';
  protocol: string;
  description: string;
  eventsSupported: string[];
}

export const FORENSICS_DOMAINS: ForensicsDomain[] = [
  {
    id: 'memory',
    title: 'Memory Forensics',
    category: 'Volatile Acquisition',
    artifactSources: ['Raw RAM dumps (.raw/.vmem)', 'Process tables & injected DLLs', 'Unencrypted network sockets & keys'],
    keyTools: ['Volatility 3', 'WinPmem', 'LiME', 'Rekall'],
    checklist: [
      'Capture volatile memory before shutting down compromised host',
      'Compute SHA-256 hash immediately upon acquisition',
      'Inspect hidden/unlinked processes and anomalous parent-child trees',
      'Correlate active sockets with command-line arguments in memory',
    ],
    sampleCommand: 'vol -f workstation_mem.raw windows.pstree && vol -f workstation_mem.raw windows.malfind',
    analystGuidance: 'Memory images expose fileless loaders, decrypted configs, and active lateral movement sessions invisible on disk.',
  },
  {
    id: 'disk',
    title: 'Disk Forensics',
    category: 'Storage & Filesystem',
    artifactSources: ['NTFS $MFT & $UsnJrnl', 'EXT4 inode tables', 'Unallocated clusters & Volume Shadow Copies'],
    keyTools: ['Autopsy', 'FTK Imager', 'The Sleuth Kit (fls/icat)', 'dc3dd'],
    checklist: [
      'Use hardware write-blocker before imaging physical media',
      'Verify bit-for-bit forensic image integrity with dual hashes',
      'Parse $MFT timestamps to detect timestomping discrepancies',
      'Carve deleted scripts and staging archives from slack space',
    ],
    sampleCommand: 'fls -r -m / evidence_disk.E01 > bodyfile.txt && mactime -b bodyfile.txt -d > timeline.csv',
    analystGuidance: 'Cross-compare $STANDARD_INFORMATION against $FILE_NAME timestamps in NTFS to uncover timestamp manipulation.',
  },
  {
    id: 'network',
    title: 'Network Forensics',
    category: 'Packet & Flow Analysis',
    artifactSources: ['Full PCAP captures', 'Zeek conn.log / dns.log / ssl.log', 'NetFlow & firewall session records'],
    keyTools: ['Wireshark', 'Zeek', 'NetworkMiner', 'tshark'],
    checklist: [
      'Extract JA3/JA4 TLS client fingerprints to spot non-browser tooling',
      'Identify DNS tunneling via high-entropy subdomain lengths',
      'Reconstruct HTTP/SMB file transfers and hash carved payloads',
      'Map beaconing jitter intervals across long-duration flows',
    ],
    sampleCommand: 'tshark -r capture.pcap -Y "dns.qry.name" -T fields -e frame.time -e ip.src -e dns.qry.name',
    analystGuidance: 'Pair Zeek metadata logs with targeted PCAP carving to triage multi-gigabyte captures quickly.',
  },
  {
    id: 'windows-events',
    title: 'Windows Event Analysis',
    category: 'Host Telemetry',
    artifactSources: ['Security.evtx (4624/4625/4672/4688)', 'Sysmon (Event IDs 1, 3, 7, 10, 11)', 'PowerShell Operational (4104)'],
    keyTools: ['EvtxECmd', 'Hayabusa', 'Chainsaw', 'Timeline Explorer'],
    checklist: [
      'Audit Logon Type 3 (Network) and Type 10 (RDP) authentication bursts',
      'Review Event ID 4104 Script Block Logging for obfuscated invocations',
      'Check Event ID 7045 for newly installed persistence services',
      'Investigate Event ID 1102 if Security audit logs were cleared',
    ],
    sampleCommand: 'hayabusa csv-timeline -d ./evtx_logs -o windows_alerts.csv --min-level medium',
    analystGuidance: 'Sysmon Event ID 1 combined with Event ID 3 provides high-fidelity process-to-network attribution.',
  },
  {
    id: 'linux-logs',
    title: 'Linux Log Analysis',
    category: 'Host Telemetry',
    artifactSources: ['/var/log/auth.log & secure', 'auditd (/var/log/audit/audit.log)', 'systemd journalctl & ~/.bash_history'],
    keyTools: ['ausearch', 'journalctl', 'osquery', 'Auditbeat'],
    checklist: [
      'Inspect accepted SSH keys and sudoers edits in /etc/sudoers.d',
      'Correlate auditd execve syscalls with UID transitions (euid=0)',
      'Verify persistence in /etc/cron*, systemd units, and LD_PRELOAD',
      'Check web server access/error logs for anomalous POST bursts',
    ],
    sampleCommand: 'ausearch -m EXECVE -ts recent | aureport -x --summary',
    analystGuidance: 'Forward Linux auditd logs off-host in real time so local tampering cannot erase root-cause evidence.',
  },
  {
    id: 'registry',
    title: 'Windows Registry Analysis',
    category: 'OS Configuration Artifacts',
    artifactSources: ['SOFTWARE & SYSTEM hives', 'NTUSER.DAT & UsrClass.dat', 'Amcache.hve & ShimCache'],
    keyTools: ['Registry Explorer', 'RECmd', 'RegRipper'],
    checklist: [
      'Inspect Run / RunOnce keys across HKLM and HKCU hives',
      'Parse ShimCache and Amcache for proof of binary execution',
      'Review UserAssist and ShellBags for interactive directory access',
      'Check USBSTOR keys for unauthorized removable media connections',
    ],
    sampleCommand: 'RECmd.exe -d ./hives --bn BatchExamples/Kroll_Batch.reb --csv ./registry_out',
    analystGuidance: 'Amcache.hve retains SHA-1 hashes and compilation metadata even after an executable is deleted.',
  },
  {
    id: 'browser',
    title: 'Browser Artifact Analysis',
    category: 'User Activity Forensics',
    artifactSources: ['SQLite History & Downloads DBs', 'IndexedDB & LocalStorage', 'Extension manifests & cache'],
    keyTools: ['Hindsight', 'DB Browser for SQLite', 'BrowsingHistoryView'],
    checklist: [
      'Trace initial phishing download referrer chains from Downloads table',
      'Inspect Zone.Identifier Alternate Data Streams (Mark of the Web)',
      'Audit sideloaded browser extensions with overly broad host permissions',
      'Check redirect chains leading to credential-harvesting domains',
    ],
    sampleCommand: 'hindsight.py -i ./ChromeProfile -o browser_timeline.xlsx',
    analystGuidance: 'Browser download tables often preserve the exact redirect sequence that delivered a malicious payload.',
  },
  {
    id: 'email',
    title: 'Email Forensics',
    category: 'Messaging Investigation',
    artifactSources: ['Raw EML/MSG MIME headers', 'Authentication-Results (SPF/DKIM/DMARC)', 'Received hop timestamps'],
    keyTools: ['MXToolbox Header Analyzer', 'emlAnalyzer', 'oletools'],
    checklist: [
      'Trace Received headers bottom-to-top to find the originating relay IP',
      'Compare Return-Path, Reply-To, and From header alignment',
      'Verify SPF, DKIM signature domain, and DMARC policy enforcement',
      'Safely extract attachment hashes without executing embedded macros',
    ],
    sampleCommand: 'emlAnalyzer -i suspicious.eml --header --url --hash',
    analystGuidance: 'Never trust display names; validate cryptographic DKIM domains and originating relay ASNs.',
  },
  {
    id: 'mobile',
    title: 'Mobile Forensics',
    category: 'iOS & Android Artifacts',
    artifactSources: ['Logical encrypted backups', 'Android ADB bugreports & SQLite DBs', 'iOS sysdiagnose & Unified Logs'],
    keyTools: ['ALEAPP / iLEAPP', 'MVT (Mobile Verification Toolkit)', 'libimobiledevice'],
    checklist: [
      'Isolate device in Faraday bag or Airplane Mode to prevent remote wipe',
      'Analyze installed configuration profiles and enterprise MDM certs',
      'Inspect SMS/messaging links and sideloaded APK certificates',
      'Run MVT indicator checks against iOS sysdiagnose archives',
    ],
    sampleCommand: 'mvt-ios check-backup --output ./mvt_report ./ios_backup',
    analystGuidance: 'Document device lock state, OS build, and SIM ICCID before beginning logical extraction.',
  },
  {
    id: 'evidence',
    title: 'Evidence Management & Chain of Custody',
    category: 'Legal & Governance',
    artifactSources: ['Evidence intake ledger', 'SHA-256 / SHA-512 hash manifests', 'Immutable WORM storage vaults'],
    keyTools: ['HashDeep', 'Timesketch', 'DFIR-IRIS'],
    checklist: [
      'Record collector name, UTC timestamp, host ID, and acquisition tool version',
      'Store original master image read-only; work exclusively on verified clones',
      'Log every transfer, access event, and hash re-verification',
      'Maintain strict access control for PII and regulated incident artifacts',
    ],
    sampleCommand: 'sha256sum evidence_disk.E01 workstation_mem.raw > chain_of_custody.sha256',
    analystGuidance: 'Unbroken chain of custody ensures technical findings hold up during regulatory audits or legal proceedings.',
  },
  {
    id: 'timeline',
    title: 'Super-Timeline Reconstruction',
    category: 'Correlation & Root Cause',
    artifactSources: ['Plaso / log2timeline databases', 'CloudTrail + IdP + Endpoint unified UTC logs', 'Network flow timestamps'],
    keyTools: ['Plaso (log2timeline)', 'Timesketch', 'KAPE'],
    checklist: [
      'Normalize every log source strictly to UTC (ISO-8601)',
      'Anchor the pivot timestamp around the earliest confirmed indicator',
      'Reconstruct dwell time from initial access through containment',
      'Tag verified root cause vs. secondary persistence artifacts',
    ],
    sampleCommand: 'log2timeline.py --storage-file case042.plaso ./triage_collection && psort.py -o l2tcsv -w supertimeline.csv case042.plaso',
    analystGuidance: 'A single normalized UTC super-timeline immediately exposes attacker dwell time and blast radius.',
  },
];

export const FORENSIC_TIMELINE_SAMPLE: ForensicTimelineEvent[] = [
  {
    timestamp: '2026-12-14T08:11:04Z',
    source: 'Email Gateway',
    artifact: 'SMTP Received + DMARC Fail',
    severity: 'High',
    detail: 'Spoofed invoice link sent to finance workstation; DKIM alignment failed.',
  },
  {
    timestamp: '2026-12-14T08:14:22Z',
    source: 'Browser Artifacts',
    artifact: 'Chrome Downloads SQLite',
    severity: 'High',
    detail: 'Archive downloaded with Mark-of-the-Web ZoneId=3 from newly registered domain.',
  },
  {
    timestamp: '2026-12-14T08:15:09Z',
    source: 'Windows Sysmon',
    artifact: 'Event ID 1 (Process Create)',
    severity: 'Critical',
    detail: 'Unsigned script interpreter spawned encoded PowerShell command from Temp directory.',
  },
  {
    timestamp: '2026-12-14T08:16:41Z',
    source: 'Zeek Network Log',
    artifact: 'ssl.log / JA4 Fingerprint',
    severity: 'Critical',
    detail: 'Periodic outbound TLS beacon detected toward 198.51.100.42:8443.',
  },
  {
    timestamp: '2026-12-14T08:19:12Z',
    source: 'ALX EDR / SOC',
    artifact: 'Automated Host Containment',
    severity: 'Info',
    detail: 'Endpoint isolated via network policy, volatile memory captured, and session tokens revoked.',
  },
];

export const CLOUD_SECURITY_MODULES: CloudSecurityModule[] = [
  {
    id: 'aws',
    title: 'AWS Security',
    domain: 'Cloud Provider',
    summary: 'Enforce AWS Organizations SCPs, IAM Identity Center short-lived credentials, IMDSv2, GuardDuty, and S3 Block Public Access.',
    controls: ['Disable root account access keys & enforce hardware MFA', 'Enable CloudTrail organization-wide multi-region logging', 'Enforce IMDSv2 across all EC2 launch templates', 'Encrypt EBS, RDS, and S3 with customer-managed KMS keys'],
    policySnippet: `{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "RequireIMDSv2",
    "Effect": "Deny",
    "Action": "ec2:RunInstances",
    "Resource": "arn:aws:ec2:*:*:instance/*",
    "Condition": {"StringNotEquals": {"ec2:MetadataHttpTokens": "required"}}
  }]
}`,
    compliance: 'CIS AWS 3.0 · NIST 800-53',
  },
  {
    id: 'azure',
    title: 'Azure Security',
    domain: 'Cloud Provider',
    summary: 'Harden Microsoft Entra ID with Conditional Access, Privileged Identity Management (PIM), Key Vault RBAC, and Defender for Cloud.',
    controls: ['Require phishing-resistant MFA for Global Administrators', 'Enable Just-In-Time (JIT) VM access and Azure Bastion', 'Disable Storage Account public blob access by policy', 'Use Managed Identities instead of service principal secrets'],
    policySnippet: `resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'alx-prod-kv'
  properties: {
    enableRbacAuthorization: true
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
  }
}`,
    compliance: 'CIS Azure 2.1 · ISO 27001',
  },
  {
    id: 'gcp',
    title: 'Google Cloud Security',
    domain: 'Cloud Provider',
    summary: 'Deploy VPC Service Controls, Workload Identity Federation, Binary Authorization, and Organization Policy constraints.',
    controls: ['Eliminate static Service Account JSON keys via Workload Identity', 'Protect BigQuery & Cloud Storage perimeters with VPC-SC', 'Enable Cloud Armor WAF and Cloud Audit Logs (Data Access)', 'Enforce Shielded VMs and Confidential Computing for sensitive workloads'],
    policySnippet: `constraint: constraints/iam.disableServiceAccountKeyCreation
listPolicy:
  allValues: DENY`,
    compliance: 'CIS GCP 3.0 · SOC 2 Type II',
  },
  {
    id: 'docker',
    title: 'Docker Security',
    domain: 'Containers & K8s',
    summary: 'Build minimal distroless images, drop Linux capabilities, mount read-only root filesystems, and scan layers in CI.',
    controls: ['Run containers as non-root UID (>10000)', 'Use multi-stage builds and distroless/chainguard base images', 'Drop ALL Linux capabilities and set --security-opt no-new-privileges', 'Sign images with Cosign and verify digests at deploy time'],
    policySnippet: `FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app
COPY --from=builder --chown=nonroot:nonroot /app/dist ./dist
USER nonroot
ENTRYPOINT ["/nodejs/bin/node", "dist/server.js"]`,
    compliance: 'CIS Docker Benchmark 1.6',
  },
  {
    id: 'kubernetes',
    title: 'Kubernetes Security',
    domain: 'Containers & K8s',
    summary: 'Enforce Pod Security Admission (Restricted), least-privilege RBAC, default-deny NetworkPolicies, and runtime eBPF telemetry.',
    controls: ['Apply Pod Security Standard: restricted across production namespaces', 'Default-deny all ingress and egress via Cilium/Calico NetworkPolicies', 'Disable automountServiceAccountToken where API access is unnecessary', 'Restrict etcd encryption at rest and API server anonymous auth'],
    policySnippet: `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]`,
    compliance: 'CIS Kubernetes 1.9 · NSA/CISA K8s Guide',
  },
  {
    id: 'container-sec',
    title: 'Container Supply-Chain Security',
    domain: 'Containers & K8s',
    summary: 'End-to-end artifact integrity combining SBOM generation, CVE gating, SLSA provenance attestations, and runtime drift prevention.',
    controls: ['Pin base images by immutable SHA-256 digest', 'Block CRITICAL CVEs with fixes available during admission', 'Attach SPDX/CycloneDX SBOMs to every OCI image', 'Detect runtime binary execution drift with Falco or Tetragon'],
    policySnippet: `cosign verify --certificate-identity-regexp="https://github.com/alx-security/.*" \\
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \\
  registry.example/alx/api@sha256:94ab...`,
    compliance: 'SLSA Level 3 · NIST SSDF',
  },
  {
    id: 'iac',
    title: 'Infrastructure as Code Security',
    domain: 'DevSecOps & IaC',
    summary: 'Shift cloud security left by linting every IaC pull request against Open Policy Agent (OPA), Checkov, and Trivy policies.',
    controls: ['Scan Terraform, CloudFormation, and Helm charts on every PR', 'Block unencrypted buckets, 0.0.0.0/0 SSH rules, and wildcard IAM', 'Separate plan and apply pipelines with mandatory peer approval', 'Run automated cloud drift detection hourly'],
    policySnippet: `package terraform.security
deny[msg] {
  resource := input.resource_changes[_]
  resource.type == "aws_security_group_rule"
  resource.change.after.cidr_blocks[_] == "0.0.0.0/0"
  resource.change.after.from_port == 22
  msg := "SSH port 22 must never be open to 0.0.0.0/0"
}`,
    compliance: 'OPA Policy-as-Code · CIS',
  },
  {
    id: 'terraform',
    title: 'Terraform Security',
    domain: 'DevSecOps & IaC',
    summary: 'Protect Terraform state files containing sensitive metadata using encrypted remote backends, state locking, and ephemeral OIDC tokens.',
    controls: ['Encrypt remote state with KMS and block public access', 'Mark secret outputs with sensitive = true and prefer ephemeral resources', 'Pin provider versions with .terraform.lock.hcl verification', 'Use short-lived OIDC federation instead of static cloud access keys'],
    policySnippet: `terraform {
  backend "s3" {
    bucket       = "alx-tf-state-prod"
    key          = "network/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}`,
    compliance: 'NIST SP 800-53 CM-2',
  },
  {
    id: 'cicd',
    title: 'CI/CD Pipeline Security',
    domain: 'DevSecOps & IaC',
    summary: 'Harden GitHub Actions and GitLab CI against pipeline poisoning, dependency confusion, and secret exfiltration.',
    controls: ['Pin third-party GitHub Actions to full 40-char commit SHAs', 'Set default GITHUB_TOKEN permissions to read-only', 'Isolate pull_request_target workflows from untrusted fork code', 'Enforce signed commits and protected deployment environments'],
    policySnippet: `permissions:
  contents: read
  id-token: write
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11`,
    compliance: 'OWASP CI/CD Top 10',
  },
  {
    id: 'secrets',
    title: 'Secrets Management',
    domain: 'DevSecOps & IaC',
    summary: 'Eliminate hardcoded credentials with centralized dynamic vaults, pre-commit secret scanners, and automated rotation.',
    controls: ['Run Gitleaks / TruffleHog pre-commit and in CI pipelines', 'Lease short-lived dynamic database credentials via Vault/Secret Manager', 'Enforce envelope encryption (DEK + KMS KEK)', 'Configure immediate automated revocation webhooks on leak detection'],
    policySnippet: `gitleaks detect --source . --redact --exit-code 1`,
    compliance: 'PCI DSS 4.0 · SOC 2',
  },
  {
    id: 'compliance',
    title: 'Cloud Compliance & CSPM',
    domain: 'Architecture',
    summary: 'Continuous automated compliance mapping across SOC 2 Type II, ISO 27001, HIPAA, PCI DSS 4.0, and GDPR.',
    controls: ['Map technical guardrails directly to audit evidence artifacts', 'Run continuous Cloud Security Posture Management (CSPM) checks', 'Enforce data residency constraints via region-locked org policies', 'Generate timestamped compliance snapshots for external auditors'],
    policySnippet: `# Automated Evidence Matrix
SOC2 CC6.1 -> Entra ID FIDO2 + IAM Least Privilege (Pass: 99.4%)
ISO A.8.24 -> KMS TLS 1.3 + AES-256-GCM Enforcement (Pass: 100%)`,
    compliance: 'SOC 2 · ISO 27001 · PCI DSS 4.0 · HIPAA',
  },
  {
    id: 'zero-trust',
    title: 'Zero Trust Architecture',
    domain: 'Architecture',
    summary: 'Never trust, always verify: continuous per-request identity verification, device health attestation, and mTLS micro-segmentation.',
    controls: ['Verify user identity + managed device posture on every session', 'Enforce mutual TLS (SPIFFE/SPIRE) for all east-west microservice traffic', 'Replace broad corporate VPNs with Identity-Aware Proxies (IAP)', 'Continuously re-evaluate session risk scores in real time'],
    policySnippet: `# NIST SP 800-207 Policy Engine Rule
Allow(Request) iff
  Identity.MFA == "FIDO2" &&
  Device.Posture == "Compliant" &&
  Workload.SPIFFE_ID in AuthorizedMeshPeers`,
    compliance: 'NIST SP 800-207 · CISA ZTMM',
  },
];

export const SECURE_LANG_GUIDES: SecureLangGuide[] = [
  {
    id: 'python',
    language: 'Python',
    topRisks: ['SQL/Command Injection', 'Unsafe Pickle Deserialization', 'SSTI in Jinja2'],
    guidelines: ['Use parameterized DB cursors and subprocess.run with shell=False', 'Replace pickle with JSON/Pydantic for untrusted payloads', 'Use secrets.token_urlsafe() instead of random for tokens'],
    vulnerableExample: `cursor.execute(f"SELECT * FROM users WHERE email = '{email}'")
os.system(f"ping -c 1 {host}")`,
    hardenedExample: `cursor.execute("SELECT * FROM users WHERE email = %s", (email,))
subprocess.run(["ping", "-c", "1", validated_host], shell=False, check=True)`,
    sastTool: 'Bandit · Semgrep · Ruff',
  },
  {
    id: 'javascript',
    language: 'JavaScript',
    topRisks: ['DOM XSS', 'Prototype Pollution', 'Regex DoS (ReDoS)'],
    guidelines: ['Never assign untrusted strings to innerHTML or eval()', 'Use Object.create(null) or Map for dynamic user keys', 'Validate inputs with Zod and enforce strict CSP headers'],
    vulnerableExample: `element.innerHTML = userComment;
const cfg = Object.assign({}, JSON.parse(rawBody));`,
    hardenedExample: `element.textContent = userComment;
const cfg = UserConfigSchema.parse(JSON.parse(rawBody));`,
    sastTool: 'ESLint Security · Semgrep · CodeQL',
  },
  {
    id: 'typescript',
    language: 'TypeScript',
    topRisks: ['Type-Erasure Runtime Trust', 'Unvalidated API Payloads', 'Unsafe React HTML Injection'],
    guidelines: ['Treat TypeScript types as compile-time only; validate at runtime with Zod', 'Avoid dangerouslySetInnerHTML without strict sanitization', 'Use Drizzle/Prisma parameterized queries and strict server auth'],
    vulnerableExample: `const { role } = req.body as { role: string };
await db.execute(sql.raw(\`UPDATE users SET role='\${role}'\`));`,
    hardenedExample: `const parsed = UpdateProfileSchema.parse(req.body);
await db.update(users).set({ displayName: parsed.displayName }).where(eq(users.id, authUser.id));`,
    sastTool: 'CodeQL · Semgrep · TypeScript Strict Mode',
  },
  {
    id: 'java',
    language: 'Java',
    topRisks: ['XXE in XML Parsers', 'Unsafe ObjectInputStream Deserialization', 'JNDI/Expression Injection'],
    guidelines: ['Disable external entities (DOCTYPE) on DocumentBuilderFactory', 'Use PreparedStatement and Spring Security method authorization', 'Avoid Java native serialization for network boundaries'],
    vulnerableExample: `Statement st = conn.createStatement();
ResultSet rs = st.executeQuery("SELECT * FROM orders WHERE id=" + orderId);`,
    hardenedExample: `PreparedStatement ps = conn.prepareStatement("SELECT * FROM orders WHERE id = ? AND owner_id = ?");
ps.setLong(1, orderId);
ps.setLong(2, principalId);`,
    sastTool: 'SpotBugs + FindSecBugs · Semgrep',
  },
  {
    id: 'c',
    language: 'C',
    topRisks: ['Buffer Overflows', 'Use-After-Free', 'Format String Vulnerabilities'],
    guidelines: ['Replace strcpy/sprintf with bounds-checked snprintf and explicit lengths', 'Compile with -fstack-protector-strong, -D_FORTIFY_SOURCE=3, PIE, and RELRO', 'Fuzz parsers continuously with libFuzzer and AddressSanitizer'],
    vulnerableExample: `char buf[64];
strcpy(buf, untrusted_input);
printf(user_msg);`,
    hardenedExample: `char buf[64];
snprintf(buf, sizeof(buf), "%s", untrusted_input);
printf("%s", user_msg);`,
    sastTool: 'Clang Static Analyzer · Cppcheck · ASan',
  },
  {
    id: 'cpp',
    language: 'C++',
    topRisks: ['Memory Corruption', 'Integer Overflow in Allocations', 'Dangling Raw Pointers'],
    guidelines: ['Prefer std::string, std::vector, std::span, and RAII smart pointers', 'Use .at() for bounds-checked indexing on untrusted offsets', 'Enable UBSan, ASan, and Control Flow Integrity in CI builds'],
    vulnerableExample: `char* data = new char[len];
memcpy(data, src, user_len);`,
    hardenedExample: `std::vector<uint8_t> data(src.begin(), src.begin() + std::min(src.size(), MAX_LEN));`,
    sastTool: 'Clang-Tidy · CodeQL · UBSan',
  },
  {
    id: 'csharp',
    language: 'C#',
    topRisks: ['Insecure BinaryFormatter', 'EF Core Raw SQL Concatenation', 'Missing Anti-Forgery Validation'],
    guidelines: ['Never use BinaryFormatter; use System.Text.Json with strict schemas', 'Use EF Core LINQ or FormattableString SQL interpolation', 'Enforce [Authorize] policies and Data Protection API for tokens'],
    vulnerableExample: `var users = db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = '" + name + "'");`,
    hardenedExample: `var users = db.Users.Where(u => u.Name == name && u.TenantId == currentTenantId).ToList();`,
    sastTool: 'Security Code Scan · Roslyn Analyzers',
  },
  {
    id: 'php',
    language: 'PHP',
    topRisks: ['SQL Injection', 'Unserialize Object Injection', 'File Inclusion (LFI/RFI)'],
    guidelines: ['Use PDO prepared statements with ATTR_EMULATE_PREPARES => false', 'Escape HTML output with htmlspecialchars($s, ENT_QUOTES, "UTF-8")', 'Hash passwords with password_hash(..., PASSWORD_ARGON2ID)'],
    vulnerableExample: `$res = mysqli_query($conn, "SELECT * FROM docs WHERE id = " . $_GET['id']);
include($_GET['page'] . ".php");`,
    hardenedExample: `$stmt = $pdo->prepare("SELECT * FROM docs WHERE id = :id AND owner_id = :uid");
$stmt->execute(['id' => (int)$_GET['id'], 'uid' => $sessionUid]);`,
    sastTool: 'Psalm Taint Analysis · PHPStan · Semgrep',
  },
  {
    id: 'go',
    language: 'Go',
    topRisks: ['SQL String Formatting', 'HTTP Server Missing Timeouts', 'Path Traversal in filepath.Join'],
    guidelines: ['Always configure ReadHeaderTimeout and IdleTimeout on http.Server', 'Use html/template (not text/template) for web rendering', 'Validate resolved paths stay inside base directory after filepath.Clean'],
    vulnerableExample: `rows, _ := db.Query(fmt.Sprintf("SELECT id FROM keys WHERE name='%s'", name))`,
    hardenedExample: `rows, err := db.QueryContext(ctx, "SELECT id FROM keys WHERE name = $1 AND org_id = $2", name, orgID)`,
    sastTool: 'gosec · govulncheck · staticcheck',
  },
  {
    id: 'rust',
    language: 'Rust',
    topRisks: ['Unchecked unsafe Blocks', 'Logic & Auth Bypass', 'Dependency Supply-Chain CVEs'],
    guidelines: ['Minimize and audit every unsafe block with safety invariants', 'Use checked arithmetic (.checked_add) for untrusted sizes', 'Run cargo-audit and cargo-deny in CI to catch vulnerable crates'],
    vulnerableExample: `let idx = untrusted_index;
let val = slice[idx]; // panics -> DoS on untrusted index`,
    hardenedExample: `let val = slice.get(untrusted_index).ok_or(AppError::InvalidRange)?;`,
    sastTool: 'Clippy · cargo-audit · cargo-deny',
  },
];

export const OSI_LAYERS: OsiLayerInfo[] = [
  {layer: 7, name: 'Application', pdu: 'Data', protocols: ['HTTPS', 'DNS', 'SSH', 'SMTP', 'gRPC'], threats: ['SQLi / XSS / SSRF', 'API BOLA & Credential Stuffing', 'DNS Spoofing'], defenses: ['WAF & Schema Validation', 'OAuth 2.1 + FIDO2 MFA', 'DNSSEC & Rate Limiting']},
  {layer: 6, name: 'Presentation', pdu: 'Data', protocols: ['TLS 1.3', 'JSON / Protobuf', 'UTF-8 / MIME'], threats: ['TLS Downgrade Attacks', 'Unsafe Deserialization', 'Encoding Smuggling'], defenses: ['Strict TLS 1.3 + HSTS', 'Safe Parsers & Strict Schemas', 'Canonical Encoding Checks']},
  {layer: 5, name: 'Session', pdu: 'Data', protocols: ['TLS Session Tickets', 'JWT / OIDC Sessions', 'RPC'], threats: ['Session Hijacking & Fixation', 'Token Replay Across ASNs'], defenses: ['Short-Lived Rotating Tokens', 'Device Posture Binding', 'Immediate Revocation Lists']},
  {layer: 4, name: 'Transport', pdu: 'Segment / Datagram', protocols: ['TCP', 'UDP', 'QUIC'], threats: ['SYN Flood DDoS', 'Port Scanning', 'TCP Sequence Prediction'], defenses: ['SYN Cookies & Anycast Scrubbing', 'Stateful Firewall Drop-All Default', 'QUIC Encrypted Headers']},
  {layer: 3, name: 'Network', pdu: 'Packet', protocols: ['IPv4', 'IPv6', 'ICMP', 'IPsec', 'BGP'], threats: ['IP Spoofing', 'BGP Route Hijacking', 'Internal Lateral Pivoting'], defenses: ['RPKI / BGP Route Validation', 'Micro-Segmentation & Zero Trust', 'uRPF & IPsec Tunnels']},
  {layer: 2, name: 'Data Link', pdu: 'Frame', protocols: ['Ethernet (802.3)', 'ARP', 'VLAN (802.1Q)', 'Wi-Fi WPA3'], threats: ['ARP Spoofing / MitM', 'MAC Flooding', 'VLAN Hopping'], defenses: ['Dynamic ARP Inspection (DAI)', '802.1X Port Auth (NAC)', 'WPA3-Enterprise']},
  {layer: 1, name: 'Physical', pdu: 'Bits', protocols: ['Fiber Optics', 'Cat6A Copper', 'RF / 5G'], threats: ['Physical Tap / Rogue Hardware', 'RF Jamming', 'Facility Intrusion'], defenses: ['MACsec Link Encryption', 'Locked Rack & Biometric Access', 'Tamper-Evident Fiber Conduits']},
];

export const ACADEMY_PATHS_2: AcademyPath2[] = [
  {id: 'p-beg', title: 'Beginner Cybersecurity', track: 'Foundation', level: 'Beginner', modules: 10, hours: 24, xp: 600, skills: ['CIA Triad', 'Threat Modeling', 'Security Hygiene'], certAlignment: 'ISC2 CC · CompTIA Security+'},
  {id: 'p-net', title: 'Networking Fundamentals', track: 'Foundation', level: 'Beginner', modules: 12, hours: 30, xp: 750, skills: ['OSI & TCP/IP', 'Subnetting', 'TLS & DNS'], certAlignment: 'Network+ · CCNA Security'},
  {id: 'p-lin', title: 'Linux Administration & Hardening', track: 'Foundation', level: 'Beginner', modules: 11, hours: 28, xp: 700, skills: ['Permissions', 'systemd', 'auditd & SELinux'], certAlignment: 'LPIC-1 · RHCSA'},
  {id: 'p-py', title: 'Python for Security Automation', track: 'Engineering & Cloud', level: 'Beginner', modules: 10, hours: 26, xp: 800, skills: ['Log Parsing', 'API Automation', 'Secure Coding'], certAlignment: 'GPYC · AppSec Foundations'},
  {id: 'p-web', title: 'Web Application Security', track: 'Offensive / AppSec', level: 'Intermediate', modules: 14, hours: 40, xp: 1100, skills: ['OWASP Top 10', 'AuthN/AuthZ', 'CSP & Defense'], certAlignment: 'PortSwigger BSCP · eWPT'},
  {id: 'p-api', title: 'API Security Engineering', track: 'Offensive / AppSec', level: 'Intermediate', modules: 9, hours: 24, xp: 950, skills: ['OWASP API Top 10', 'OAuth 2.1 / JWT', 'GraphQL Hardening'], certAlignment: 'CASA · OWASP ASVS'},
  {id: 'p-cloud', title: 'Cloud Security Specialist', track: 'Engineering & Cloud', level: 'Intermediate', modules: 15, hours: 42, xp: 1250, skills: ['AWS/Azure/GCP IAM', 'Kubernetes', 'Terraform OPA'], certAlignment: 'CCSP · CKS'},
  {id: 'p-soc', title: 'SOC Analyst (Tier 1 to Tier 3)', track: 'Defensive / SOC', level: 'Intermediate', modules: 16, hours: 48, xp: 1300, skills: ['SIEM Triage', 'Sigma Rules', 'Incident Containment'], certAlignment: 'BTL1 · CySA+ · SC-200'},
  {id: 'p-hunt', title: 'Proactive Threat Hunter', track: 'Defensive / SOC', level: 'Advanced', modules: 12, hours: 38, xp: 1400, skills: ['Hypothesis Hunting', 'KQL / Splunk', 'MITRE ATT&CK'], certAlignment: 'GCIA · GCTI'},
  {id: 'p-dfir', title: 'Digital Forensics & IR', track: 'Defensive / SOC', level: 'Advanced', modules: 14, hours: 46, xp: 1450, skills: ['Memory & Disk DFIR', 'Timeline Analysis', 'Chain of Custody'], certAlignment: 'GCFA · GCFE · BTL2'},
  {id: 'p-mal', title: 'Malware Analysis Fundamentals', track: 'Defensive / SOC', level: 'Advanced', modules: 12, hours: 44, xp: 1500, skills: ['Static Triage', 'YARA Authoring', 'Sandbox Analysis'], certAlignment: 'GREM · PMAT'},
  {id: 'p-rev', title: 'Reverse Engineering', track: 'Offensive / AppSec', level: 'Advanced', modules: 13, hours: 50, xp: 1600, skills: ['Ghidra Decompilation', 'x86-64 / ARM64', 'ELF & PE Formats'], certAlignment: 'GREM · OSED'},
  {id: 'p-bb', title: 'Ethical Bug Bounty Methodology', track: 'Offensive / AppSec', level: 'Intermediate', modules: 11, hours: 32, xp: 1150, skills: ['Scope Verification', 'Recon Automation', 'Responsible Reports'], certAlignment: 'BSCP · PNPT'},
  {id: 'p-red', title: 'Authorized Red Team Operations', track: 'Offensive / AppSec', level: 'Advanced', modules: 15, hours: 54, xp: 1650, skills: ['Adversary Emulation', 'AD Defense Testing', 'Executive Debrief'], certAlignment: 'CRTO · OSCP'},
  {id: 'p-blue', title: 'Blue Team Detection Engineering', track: 'Defensive / SOC', level: 'Intermediate', modules: 13, hours: 38, xp: 1250, skills: ['EDR Telemetry', 'Detection-as-Code', 'Alert Tuning'], certAlignment: 'CCD · BTL1'},
  {id: 'p-purp', title: 'Purple Team Validation', track: 'Defensive / SOC', level: 'Advanced', modules: 10, hours: 30, xp: 1350, skills: ['Atomic Testing', 'Gap Closure', 'Control Metrics'], certAlignment: 'MITRE ATT&CK Defender'},
  {id: 'p-eng', title: 'Security Engineer (DevSecOps)', track: 'Engineering & Cloud', level: 'Advanced', modules: 14, hours: 45, xp: 1500, skills: ['SAST/DAST/SCA', 'CI/CD Hardening', 'SBOM & Cosign'], certAlignment: 'CISSP · AWS Security'},
  {id: 'p-arch', title: 'Enterprise Security Architect', track: 'Engineering & Cloud', level: 'Advanced', modules: 12, hours: 40, xp: 1700, skills: ['Zero Trust Design', 'NIST CSF 2.0', 'Board Risk Strategy'], certAlignment: 'CISSP-ISSAP · SABSA'},
];

export const ENTERPRISE_INTEGRATIONS: EnterpriseIntegration[] = [
  {id: 'int-github', name: 'GitHub Advanced Security', category: 'Code & DevSecOps', protocol: 'GitHub App / OIDC Webhook', description: 'Sync CodeQL alerts, Dependabot advisories, and Secret Scanning push protections.', eventsSupported: ['code_scanning_alert', 'secret_scanning_alert', 'dependabot_alert']},
  {id: 'int-gitlab', name: 'GitLab Ultimate DevSecOps', category: 'Code & DevSecOps', protocol: 'REST API / Pipeline Webhook', description: 'Ingest SAST, container scanning, and CycloneDX SBOM reports from CI pipelines.', eventsSupported: ['pipeline_security_report', 'vulnerability_detected']},
  {id: 'int-jira', name: 'Atlassian Jira', category: 'Ticketing & ChatOps', protocol: 'OAuth 2.0 / Bi-directional Sync', description: 'Automatically open remediation tickets from Critical SOC cases with SLA tracking.', eventsSupported: ['case_escalated', 'sla_breach_warning']},
  {id: 'int-slack', name: 'Slack Security Channels', category: 'Ticketing & ChatOps', protocol: 'Incoming Webhook / Slash Bot', description: 'Deliver real-time Critical alert summaries and one-click containment approvals.', eventsSupported: ['critical_alert', 'kev_advisory', 'case_status_change']},
  {id: 'int-discord', name: 'Discord Research Ops', category: 'Ticketing & ChatOps', protocol: 'Webhook Connector', description: 'Stream Cyber News bulletins, daily lab challenges, and threat intel digests.', eventsSupported: ['cve_digest', 'challenge_published']},
  {id: 'int-teams', name: 'Microsoft Teams', category: 'Ticketing & ChatOps', protocol: 'Adaptive Cards Webhook', description: 'Route executive incident briefings and compliance posture notifications to Teams.', eventsSupported: ['incident_briefing', 'compliance_drift']},
  {id: 'int-splunk', name: 'Splunk Enterprise Security', category: 'SIEM & XDR', protocol: 'HEC (HTTP Event Collector)', description: 'Export Sigma detections as SPL saved searches and ingest notable events.', eventsSupported: ['notable_event', 'audit_log_forward']},
  {id: 'int-elastic', name: 'Elastic Security', category: 'SIEM & XDR', protocol: 'Elasticsearch API / EQL', description: 'Synchronize EQL threat-hunting rules, IOC lists, and case timelines.', eventsSupported: ['eql_alert', 'ioc_match']},
  {id: 'int-wazuh', name: 'Wazuh Open-Source XDR', category: 'SIEM & XDR', protocol: 'REST Manager API', description: 'Correlate endpoint File Integrity Monitoring (FIM), SCA benchmarks, and active responses.', eventsSupported: ['fim_alert', 'sca_drift', 'rootcheck']},
  {id: 'int-crowdsec', name: 'CrowdSec Collaborative IPS', category: 'SIEM & XDR', protocol: 'LAPI / Bouncer Webhook', description: 'Share community-verified malicious scanner IPs and automate perimeter edge blocks.', eventsSupported: ['ban_decision', 'behavior_scenario']},
  {id: 'int-vt', name: 'VirusTotal API v3', category: 'Threat Intel', protocol: 'Server-Side Proxy REST API', description: 'Enrich file hashes, domains, and URLs during SOC IOC investigations.', eventsSupported: ['hash_lookup', 'domain_reputation']},
  {id: 'int-shodan', name: 'Shodan Monitor API', category: 'Threat Intel', protocol: 'Server-Side Proxy REST API', description: 'Continuously audit authorized external attack surface ports and TLS certificates.', eventsSupported: ['exposed_service_alert', 'cert_expiry']},
];
