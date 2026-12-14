import React, {useCallback, useEffect, useMemo, useState} from 'react';
import {onAuthStateChanged, type User as FirebaseUser} from 'firebase/auth';
import {
  Activity,
  ArrowRight,
  Bell,
  Bot,
  Cloud,
  Code2,
  FlaskConical,
  Globe,
  HardDrive,
  Keyboard,
  Menu,
  Moon,
  Network,
  Search,
  Shield,
  Sun,
  Terminal,
  User,
  X,
} from 'lucide-react';
import {auth, authFetch, logOut, signInWithGoogle} from './lib/firebase';
import {
  ASSETS,
  CYBER_LABS,
  type CyberLab,
  ENTERPRISE_SERVICES,
  type SectionId,
} from './data/platformData';
import {THREAT_ADVISORIES} from './data/intelligenceData';
import {SECURITY_TOOLS} from './data/toolsData';
import {
  CLOUD_SECURITY_MODULES,
  FORENSICS_DOMAINS,
  SECURE_LANG_GUIDES,
} from './data/centersData';
import {BootSequence} from './components/BootSequence';
import {CustomCursor} from './components/CustomCursor';
import {CyberGlobe3D} from './components/CyberGlobe3D';
import {CommandPalette} from './components/CommandPalette';
import {CyberLabsSection} from './components/CyberLabsSection';
import {ToolLibrarySection} from './components/ToolLibrarySection';
import {OnlineUtilitiesSection} from './components/OnlineUtilitiesSection';
import {IntelligenceSection} from './components/IntelligenceSection';
import {SOCCenterSection, type SocCaseItem} from './components/SOCCenterSection';
import {ForensicsAndCloudSection} from './components/ForensicsAndCloudSection';
import {SecureDevAndNetLabSection} from './components/SecureDevAndNetLabSection';
import {
  type AuditLogItem,
  EnterpriseNewsSection,
  type WorkspaceTaskItem,
} from './components/EnterpriseNewsWorkspaceSection';
import {JarvisAssistant} from './components/JarvisAssistant';
import {
  AcademyAndCommunitySection,
  type UserBookmark,
  type UserNote,
} from './components/AcademyAndCommunitySection';
import {OfflineBanner, PWAInstallButton} from './components/PWAInstallButton';

type UiLocale = 'EN' | 'ES' | 'FR' | 'DE' | 'JA';

const LOCALE_COPY: Record<
  UiLocale,
  {
    nav: Record<'home' | 'dashboard' | 'threats' | 'labs' | 'academy', string>;
    eyebrow: string;
    headline: string;
    subhead: string;
    ctaAssess: string;
    ctaLabs: string;
    ctaResearch: string;
    ctaJarvis: string;
  }
> = {
  EN: {
    nav: {
      home: 'Overview',
      dashboard: 'SOC 2.0',
      threats: 'Threat Intel',
      labs: 'Labs',
      academy: 'Academy',
    },
    eyebrow: 'Protect · Detect · Defend',
    headline: 'Advanced Cybersecurity Solutions',
    subhead:
      'ALX Security unites a 15-mode AI Security Copilot, SOC 2.0 operations, Threat Intelligence, Digital Forensics, Cloud Security, Secure Development, Network Labs, and Cyber Academy into one unified enterprise ecosystem.',
    ctaAssess: 'Security Assessment',
    ctaLabs: 'Explore Labs',
    ctaResearch: 'Research Center',
    ctaJarvis: 'Talk with Jarvis',
  },
  ES: {
    nav: {
      home: 'Inicio',
      dashboard: 'SOC 2.0',
      threats: 'Inteligencia',
      labs: 'Laboratorios',
      academy: 'Academia',
    },
    eyebrow: 'Proteger · Detectar · Defender',
    headline: 'Soluciones Avanzadas de Ciberseguridad',
    subhead:
      'ALX Security integra un Copiloto de IA de 15 modos, SOC 2.0, Inteligencia de Amenazas, Forense Digital, Seguridad en la Nube, Desarrollo Seguro y Academia Cyber en un solo ecosistema.',
    ctaAssess: 'Evaluación de Seguridad',
    ctaLabs: 'Explorar Laboratorios',
    ctaResearch: 'Centro de Investigación',
    ctaJarvis: 'Hablar con Jarvis',
  },
  FR: {
    nav: {
      home: 'Aperçu',
      dashboard: 'SOC 2.0',
      threats: 'Renseignement',
      labs: 'Labs',
      academy: 'Académie',
    },
    eyebrow: 'Protéger · Détecter · Défendre',
    headline: 'Solutions Avancées de Cybersécurité',
    subhead:
      'ALX Security réunit un copilote IA à 15 modes, un SOC 2.0, le renseignement sur les menaces, la criminalistique numérique, la sécurité Cloud et le développement sécurisé.',
    ctaAssess: 'Audit de Sécurité',
    ctaLabs: 'Explorer les Labs',
    ctaResearch: 'Centre de Recherche',
    ctaJarvis: 'Parler à Jarvis',
  },
  DE: {
    nav: {
      home: 'Übersicht',
      dashboard: 'SOC 2.0',
      threats: 'Threat Intel',
      labs: 'Labore',
      academy: 'Akademie',
    },
    eyebrow: 'Schützen · Erkennen · Verteidigen',
    headline: 'Fortschrittliche Cybersicherheitslösungen',
    subhead:
      'ALX Security vereint einen 15-Modi-KI-Sicherheits-Copiloten, SOC 2.0, Threat Intelligence, Digitale Forensik, Cloud-Sicherheit und Secure Development in einer Plattform.',
    ctaAssess: 'Sicherheitsbewertung',
    ctaLabs: 'Labore erkunden',
    ctaResearch: 'Forschungszentrum',
    ctaJarvis: 'Mit Jarvis sprechen',
  },
  JA: {
    nav: {
      home: '概要',
      dashboard: 'SOC 2.0',
      threats: '脅威情報',
      labs: 'ラボ',
      academy: 'アカデミー',
    },
    eyebrow: '防御 · 検知 · 対処',
    headline: '次世代サイバーセキュリティ基盤',
    subhead:
      'ALX Security は 15 専門モードの AI コパイロット、SOC 2.0、脅威インテリジェンス、デジタルフォレンジック、クラウドセキュリティ、セキュア開発を一元化します。',
    ctaAssess: 'セキュリティ評価',
    ctaLabs: 'ラボを探索',
    ctaResearch: 'リサーチセンター',
    ctaJarvis: 'Jarvis に相談',
  },
};

const WORKSPACE_TABS: Array<{id: SectionId; label: string}> = [
  {id: 'home', label: 'Home'},
  {id: 'dashboard', label: 'SOC 2.0'},
  {id: 'threats', label: 'Threat Intel'},
  {id: 'forensics', label: 'Forensics'},
  {id: 'cloud', label: 'Cloud Security'},
  {id: 'securedev', label: 'Secure Dev'},
  {id: 'netlab', label: 'Network Lab'},
  {id: 'labs', label: 'Cyber Labs'},
  {id: 'tools', label: 'Tool Library'},
  {id: 'utilities', label: 'Utilities'},
  {id: 'research', label: 'Research'},
  {id: 'knowledge', label: 'Knowledge Base'},
  {id: 'news', label: 'Cyber News'},
  {id: 'academy', label: 'Academy 2.0'},
  {id: 'enterprise', label: 'Enterprise'},
  {id: 'profile', label: 'Workspace'},
  {id: 'services', label: 'Services'},
  {id: 'projects', label: 'Projects'},
  {id: 'blog', label: 'Blog'},
  {id: 'contact', label: 'Assessment'},
];

interface NotificationItem {
  id: string;
  title: string;
  detail: string;
  severity: 'critical' | 'info' | 'success';
  time: string;
  target: SectionId;
  unread: boolean;
}

const LOCAL_LABS_KEY = 'alx_guest_labs_v1';
const LOCAL_BOOKMARKS_KEY = 'alx_guest_bookmarks_v1';
const LOCAL_NOTES_KEY = 'alx_guest_notes_v1';
const LOCAL_TASKS_KEY = 'alx_guest_tasks_v1';

const DEFAULT_TASKS: WorkspaceTaskItem[] = [
  {
    id: 1001,
    title: 'Complete Kubernetes RBAC Privilege Escalation Lab',
    category: 'Study Plan',
    dueDate: '2026-12-18',
    priority: 'High',
    completed: false,
  },
  {
    id: 1002,
    title: 'Review CISA KEV Edge Appliance Patch Advisory',
    category: 'SOC Triage',
    dueDate: '2026-12-16',
    priority: 'Critical',
    completed: false,
  },
];

const DEFAULT_AUDIT_LOGS: AuditLogItem[] = [
  {
    id: 1,
    action: 'FIDO2_POLICY_VERIFIED',
    target: 'Enterprise SSO & Passkey Enforcement',
    outcome: 'SUCCESS',
    createdAt: '2026-12-14T08:15:00Z',
  },
  {
    id: 2,
    action: 'SIGMA_RULE_SYNCED',
    target: 'SOC 2.0 Detection Library (Kerberoasting T1558.003)',
    outcome: 'SUCCESS',
    createdAt: '2026-12-14T07:42:00Z',
  },
];

export default function App() {
  const [showBoot, setShowBoot] = useState<boolean>(() => {
    try {
      return !sessionStorage.getItem('alx_boot_done');
    } catch {
      return false;
    }
  });
  const [activeSection, setActiveSection] = useState<SectionId>('home');
  const [darkMode, setDarkMode] = useState(true);
  const [locale, setLocale] = useState<UiLocale>('EN');
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [jarvisOpen, setJarvisOpen] = useState(false);
  const [queuedPrompt, setQueuedPrompt] = useState<string | null>(null);
  const [queuedMode, setQueuedMode] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [selectedToolId, setSelectedToolId] = useState<string | null>(null);
  const [selectedLabId, setSelectedLabId] = useState<string | null>(null);
  const [newsletterEmail, setNewsletterEmail] = useState('');
  const [newsletterSubscribed, setNewsletterSubscribed] = useState(false);

  const [notifications, setNotifications] = useState<NotificationItem[]>(() => [
    {
      id: 'notif-kev',
      title: `CISA KEV Alert: ${THREAT_ADVISORIES[0]?.cveId || 'CVE-2024-3094'}`,
      detail: `${THREAT_ADVISORIES[0]?.title || 'Critical Edge Vulnerability'} — immediate triage recommended.`,
      severity: 'critical',
      time: '4m ago',
      target: 'threats',
      unread: true,
    },
    {
      id: 'notif-soc',
      title: 'SOC 2.0 Case Queue Active',
      detail: 'Sigma & YARA rule packs synchronized with MITRE ATT&CK v15 Navigator.',
      severity: 'info',
      time: '18m ago',
      target: 'dashboard',
      unread: true,
    },
    {
      id: 'notif-jarvis',
      title: 'Jarvis AI Copilot Upgraded',
      detail: '15 cybersecurity specialist modes now available via ⌘J.',
      severity: 'success',
      time: '1h ago',
      target: 'home',
      unread: false,
    },
  ]);

  // User & Cloud SQL persistent state
  const [firebaseUser, setFirebaseUser] = useState<FirebaseUser | null>(null);
  const [xp, setXp] = useState(250);
  const [claimedChallenges, setClaimedChallenges] = useState<Set<string>>(() => new Set());
  const [socCases, setSocCases] = useState<SocCaseItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>(DEFAULT_AUDIT_LOGS);
  const [completedLabIds, setCompletedLabIds] = useState<Set<string>>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(LOCAL_LABS_KEY) || '[]');
      return new Set<string>(Array.isArray(saved) ? saved : []);
    } catch {
      return new Set();
    }
  });
  const [bookmarks, setBookmarks] = useState<UserBookmark[]>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(LOCAL_BOOKMARKS_KEY) || '[]');
      return Array.isArray(saved) ? saved : [];
    } catch {
      return [];
    }
  });
  const [notes, setNotes] = useState<UserNote[]>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(LOCAL_NOTES_KEY) || '[]');
      return Array.isArray(saved) ? saved : [];
    } catch {
      return [];
    }
  });
  const [tasks, setTasks] = useState<WorkspaceTaskItem[]>(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(LOCAL_TASKS_KEY) || 'null');
      return Array.isArray(saved) ? saved : DEFAULT_TASKS;
    } catch {
      return DEFAULT_TASKS;
    }
  });

  const t = LOCALE_COPY[locale];

  const primaryNav = useMemo<Array<{id: SectionId; label: string}>>(
    () => [
      {id: 'home', label: t.nav.home},
      {id: 'dashboard', label: t.nav.dashboard},
      {id: 'threats', label: t.nav.threats},
      {id: 'labs', label: t.nav.labs},
      {id: 'academy', label: t.nav.academy},
    ],
    [t],
  );

  const unreadCount = useMemo(
    () => notifications.filter((n) => n.unread).length,
    [notifications],
  );

  const pushNotification = useCallback(
    (title: string, detail: string, severity: NotificationItem['severity'], target: SectionId) => {
      setNotifications((prev) => [
        {
          id: `n-${Date.now()}`,
          title,
          detail,
          severity,
          time: 'Just now',
          target,
          unread: true,
        },
        ...prev.slice(0, 14),
      ]);
    },
    [],
  );

  // Sync dark class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  // Global keyboard shortcuts: Cmd/Ctrl+K (Search), Cmd/Ctrl+J (Jarvis), ? (Shortcuts help)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      const isTyping = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT';

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'j') {
        e.preventDefault();
        setJarvisOpen((prev) => !prev);
        return;
      }
      if (!isTyping && e.key === '?' && !e.metaKey && !e.ctrlKey) {
        e.preventDefault();
        setShortcutsOpen((prev) => !prev);
      }
      if (e.key === 'Escape') {
        setShortcutsOpen(false);
        setNotificationsOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  // Sync Firebase Auth + Cloud SQL PostgreSQL profile
  const loadCloudProfile = useCallback(async () => {
    try {
      const res = await authFetch('/api/profile');
      if (!res.ok) return;
      const data = await res.json();
      if (data?.user) {
        setXp(Number(data.user.xp) || 250);
      }
      if (Array.isArray(data?.completedLabs)) {
        setCompletedLabIds(new Set(data.completedLabs.map((l: {labId: string}) => l.labId)));
      }
      if (Array.isArray(data?.bookmarks)) {
        setBookmarks(data.bookmarks);
      }
      if (Array.isArray(data?.notes)) {
        setNotes(data.notes);
      }
      if (Array.isArray(data?.socCases)) {
        setSocCases(data.socCases);
      }
      if (Array.isArray(data?.tasks)) {
        setTasks(data.tasks.length > 0 ? data.tasks : DEFAULT_TASKS);
      }
      if (Array.isArray(data?.auditLogs) && data.auditLogs.length > 0) {
        setAuditLogs(data.auditLogs);
      }
    } catch {
      // Keep local state gracefully if offline
    }
  }, []);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, (u) => {
      setFirebaseUser(u);
      if (u) {
        loadCloudProfile();
      }
    });
    return () => unsubscribe();
  }, [loadCloudProfile]);

  const bookmarkedIds = useMemo(
    () => new Set(bookmarks.map((b) => `${b.itemType}:${b.itemId}`)),
    [bookmarks],
  );

  const navigateTo = useCallback((section: SectionId) => {
    setActiveSection(section);
    setMobileMenuOpen(false);
    setNotificationsOpen(false);
    window.scrollTo({top: 0, behavior: 'smooth'});
  }, []);

  const handleAskJarvis = useCallback((prompt: string, mode?: string) => {
    setQueuedPrompt(prompt);
    if (mode) setQueuedMode(mode);
    setJarvisOpen(true);
  }, []);

  const handleOpenJarvisFromPalette = useCallback((prompt?: string, mode?: string) => {
    if (prompt) setQueuedPrompt(prompt);
    if (mode) setQueuedMode(mode);
    setJarvisOpen(true);
  }, []);

  const handleSignIn = async () => {
    try {
      await signInWithGoogle();
    } catch (err) {
      console.error('Sign-in cancelled or failed:', err);
    }
  };

  const handleSignOut = async () => {
    await logOut();
    setFirebaseUser(null);
  };

  const handleCompleteLab = async (lab: CyberLab) => {
    if (completedLabIds.has(lab.id)) return;
    const next = new Set(completedLabIds);
    next.add(lab.id);
    setCompletedLabIds(next);
    setXp((prev) => prev + lab.xp);
    pushNotification(
      `Lab Completed: ${lab.title}`,
      `Earned +${lab.xp} XP and unlocked badge "${lab.badge}".`,
      'success',
      'profile',
    );

    if (firebaseUser) {
      try {
        const res = await authFetch('/api/labs/complete', {
          method: 'POST',
          body: JSON.stringify({labId: lab.id, xpReward: lab.xp}),
        });
        if (res.ok) {
          const data = await res.json();
          if (typeof data.xp === 'number') setXp(data.xp);
        }
      } catch {
        // Optimistic update already applied
      }
    } else {
      localStorage.setItem(LOCAL_LABS_KEY, JSON.stringify(Array.from(next)));
    }
  };

  const handleAwardBonusXp = useCallback(
    (amount: number, challengeId: string) => {
      if (claimedChallenges.has(challengeId)) return;
      setClaimedChallenges((prev) => new Set(prev).add(challengeId));
      setXp((prev) => prev + amount);
      pushNotification(
        'Daily Challenge Verified',
        `Awarded +${amount} XP toward your Cyber Academy defender rank.`,
        'success',
        'academy',
      );
    },
    [claimedChallenges, pushNotification],
  );

  const handleToggleBookmark = async (itemType: string, itemId: string, title: string) => {
    const exists = bookmarks.some((b) => b.itemType === itemType && b.itemId === itemId);
    const updated = exists
      ? bookmarks.filter((b) => !(b.itemType === itemType && b.itemId === itemId))
      : [{itemType, itemId, title}, ...bookmarks];
    setBookmarks(updated);

    if (firebaseUser) {
      try {
        await authFetch('/api/bookmarks/toggle', {
          method: 'POST',
          body: JSON.stringify({itemType, itemId, title}),
        });
      } catch {
        // Ignore network error
      }
    } else {
      localStorage.setItem(LOCAL_BOOKMARKS_KEY, JSON.stringify(updated));
    }
  };

  const handleCreateNote = async (
    title: string,
    content: string,
    category: string,
    encrypted = false,
  ) => {
    if (firebaseUser) {
      const res = await authFetch('/api/notes', {
        method: 'POST',
        body: JSON.stringify({title, content, category, encrypted}),
      });
      if (res.ok) {
        const data = await res.json();
        if (data.note) setNotes((prev) => [data.note, ...prev]);
        return;
      }
    }
    const localNote: UserNote = {id: Date.now(), title, content, category, encrypted};
    const next = [localNote, ...notes];
    setNotes(next);
    localStorage.setItem(LOCAL_NOTES_KEY, JSON.stringify(next));
  };

  const handleDeleteNote = async (id: number) => {
    const next = notes.filter((n) => n.id !== id);
    setNotes(next);
    if (firebaseUser) {
      try {
        await authFetch(`/api/notes/${id}`, {method: 'DELETE'});
      } catch {
        // Ignore error
      }
    } else {
      localStorage.setItem(LOCAL_NOTES_KEY, JSON.stringify(next));
    }
  };

  const handleTasksChange = useCallback(
    (nextTasks: WorkspaceTaskItem[]) => {
      setTasks(nextTasks);
      if (!firebaseUser) {
        try {
          localStorage.setItem(LOCAL_TASKS_KEY, JSON.stringify(nextTasks));
        } catch {
          // Ignore storage error
        }
      }
    },
    [firebaseUser],
  );

  const handleRecordAudit = useCallback(
    (action: string, target: string) => {
      const entry: AuditLogItem = {
        id: Date.now(),
        action,
        target,
        outcome: 'SUCCESS',
        createdAt: new Date().toISOString(),
      };
      setAuditLogs((prev) => [entry, ...prev.slice(0, 49)]);
      if (firebaseUser) {
        authFetch('/api/enterprise/audit', {
          method: 'POST',
          body: JSON.stringify({action, target, outcome: 'SUCCESS'}),
        }).catch(() => {});
      }
    },
    [firebaseUser],
  );

  return (
    <div className="relative min-h-screen bg-slate-50 text-slate-900 transition-colors duration-200 dark:bg-[#05070D] dark:text-slate-100">
      {/* Subtle architectural background grid & atmospheric light */}
      <div
        aria-hidden="true"
        className="cyber-hex-grid pointer-events-none fixed inset-0 z-0 opacity-70"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 z-0 bg-[radial-gradient(ellipse_at_top_right,rgba(0,229,255,0.09),transparent_48%),radial-gradient(ellipse_at_bottom_left,rgba(124,58,237,0.07),transparent_45%)]"
      />

      {showBoot && (
        <BootSequence
          onComplete={() => {
            try {
              sessionStorage.setItem('alx_boot_done', '1');
            } catch {
              // Ignore storage restrictions
            }
            setShowBoot(false);
          }}
        />
      )}

      <CustomCursor />

      {/* Sticky 3-Zone Top Navigation Bar */}
      <header className="sticky top-0 z-40 border-b border-slate-200/80 bg-white/85 backdrop-blur-md dark:border-slate-800/80 dark:bg-[#05070D]/85">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-6 px-6">
          {/* Zone 1: Clean single-element brand wordmark */}
          <button
            type="button"
            onClick={() => navigateTo('home')}
            className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 dark:text-white"
          >
            ALX Security
          </button>

          {/* Zone 2: 5 concise single-line primary navigation links */}
          <nav
            aria-label="Primary Navigation"
            className="hidden items-center gap-7 text-sm font-medium md:flex"
          >
            {primaryNav.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => navigateTo(item.id)}
                className={`relative py-1 transition-colors whitespace-nowrap shrink-0 ${
                  activeSection === item.id
                    ? 'text-cyan-600 dark:text-cyan-400'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          {/* Zone 3: Primary CTA + clean functional controls */}
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open global search and command palette"
              className="hidden items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs text-slate-500 transition-colors hover:border-cyan-500/50 hover:text-slate-900 sm:inline-flex dark:border-slate-800 dark:text-slate-400 dark:hover:text-white whitespace-nowrap shrink-0"
            >
              <Search className="h-3.5 w-3.5" />
              <span className="font-mono text-[11px]">⌘K</span>
            </button>

            {/* Multi-Language Switcher */}
            <label htmlFor="alx-locale" className="sr-only">
              Select interface language
            </label>
            <select
              id="alx-locale"
              value={locale}
              onChange={(e) => setLocale(e.target.value as UiLocale)}
              className="hidden rounded-lg border border-slate-200 bg-transparent px-2 py-1.5 font-mono text-[11px] font-medium text-slate-600 focus:border-cyan-500 focus:outline-none lg:block dark:border-slate-800 dark:text-slate-300"
            >
              <option value="EN">EN</option>
              <option value="ES">ES</option>
              <option value="FR">FR</option>
              <option value="DE">DE</option>
              <option value="JA">JA</option>
            </select>

            {/* Real-time Notifications Drawer Toggle */}
            <div className="relative">
              <button
                type="button"
                onClick={() => setNotificationsOpen((o) => !o)}
                aria-label="Open security notifications"
                className="relative rounded-lg p-2 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute top-1.5 right-1.5 flex h-2 w-2 rounded-full bg-rose-500" />
                )}
              </button>

              {notificationsOpen && (
                <div className="absolute right-0 mt-2 w-80 overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-[#0B1120]">
                  <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 dark:border-slate-800">
                    <p className="text-xs font-semibold text-slate-900 dark:text-white">
                      Security Notifications ({unreadCount})
                    </p>
                    <button
                      type="button"
                      onClick={() =>
                        setNotifications((prev) => prev.map((n) => ({...n, unread: false})))
                      }
                      className="text-[11px] font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                    >
                      Mark all read
                    </button>
                  </div>
                  <ul className="max-h-80 divide-y divide-slate-100 overflow-y-auto dark:divide-slate-800">
                    {notifications.map((n) => (
                      <li key={n.id}>
                        <button
                          type="button"
                          onClick={() => {
                            setNotifications((prev) =>
                              prev.map((item) =>
                                item.id === n.id ? {...item, unread: false} : item,
                              ),
                            );
                            navigateTo(n.target);
                          }}
                          className="w-full px-4 py-3 text-left transition-colors hover:bg-slate-50 dark:hover:bg-slate-900/70"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <p className="truncate text-xs font-semibold text-slate-900 dark:text-white">
                              {n.title}
                            </p>
                            <span className="shrink-0 font-mono text-[10px] text-slate-400">
                              {n.time}
                            </span>
                          </div>
                          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                            {n.detail}
                          </p>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label="Toggle dark and light theme"
              className="rounded-lg p-2 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            <button
              type="button"
              onClick={() => navigateTo('profile')}
              aria-label="Personal workspace and profile"
              className="rounded-lg p-2 text-slate-500 transition-colors hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
            >
              <User className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={() => setJarvisOpen((o) => !o)}
              className="btn-glow-cyan inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300 whitespace-nowrap shrink-0"
            >
              <Bot className="h-3.5 w-3.5" />
              Jarvis AI
            </button>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((m) => !m)}
              aria-label="Toggle navigation menu"
              className="rounded-lg p-2 text-slate-500 hover:bg-slate-100 md:hidden dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>
        </div>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="border-t border-slate-200 bg-white px-6 py-4 md:hidden dark:border-slate-800 dark:bg-[#0B1120]">
            <div className="grid grid-cols-2 gap-2">
              {WORKSPACE_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => navigateTo(tab.id)}
                  className={`rounded-lg px-3 py-2 text-left text-xs font-medium ${
                    activeSection === tab.id
                      ? 'bg-cyan-500/15 text-cyan-600 dark:text-cyan-300'
                      : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>
        )}
      </header>

      {/* Secondary Workspace Switcher Bar (Non-sticky to honor mobile sticky cap) */}
      <div className="relative z-20 border-b border-slate-200/70 bg-white/60 dark:border-slate-800/70 dark:bg-[#0B1120]/50">
        <div className="mx-auto flex max-w-7xl items-center gap-1 overflow-x-auto px-6 py-2">
          {WORKSPACE_TABS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => navigateTo(tab.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeSection === tab.id
                  ? 'bg-slate-900 text-white dark:bg-slate-800 dark:text-cyan-300'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Main Content Viewport */}
      <main className="relative z-10">
        {activeSection === 'home' && (
          <div className="mx-auto max-w-7xl px-6 py-12 lg:py-16">
            {/* Hero 2-Column Split */}
            <section className="grid items-stretch gap-10 lg:grid-cols-12">
              <div className="flex flex-col justify-center lg:col-span-6">
                <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
                  {t.eyebrow}
                </p>
                <h1 className="mt-3 font-display text-4xl font-semibold tracking-tight text-slate-900 sm:text-5xl lg:text-[3.5rem] lg:leading-[1.08] dark:text-white">
                  {t.headline}
                </h1>
                <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-600 dark:text-slate-300">
                  {t.subhead}
                </p>

                <div className="mt-8 flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={() => navigateTo('contact')}
                    className="btn-glow-cyan inline-flex items-center gap-2 rounded-xl bg-cyan-400 px-5 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-300 whitespace-nowrap"
                  >
                    {t.ctaAssess}
                    <ArrowRight className="h-4 w-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => navigateTo('labs')}
                    className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-4 py-3 text-sm font-medium text-slate-900 transition-colors hover:border-cyan-500/60 dark:border-slate-700 dark:bg-[#0B1120] dark:text-white whitespace-nowrap"
                  >
                    {t.ctaLabs}
                  </button>
                  <button
                    type="button"
                    onClick={() => navigateTo('research')}
                    className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-4 py-3 text-sm font-medium text-slate-900 transition-colors hover:border-cyan-500/60 dark:border-slate-700 dark:bg-[#0B1120] dark:text-white whitespace-nowrap"
                  >
                    {t.ctaResearch}
                  </button>
                  <button
                    type="button"
                    onClick={() => setJarvisOpen(true)}
                    className="inline-flex items-center gap-2 rounded-xl px-4 py-3 text-sm font-medium text-cyan-700 transition-colors hover:bg-cyan-500/10 dark:text-cyan-300 whitespace-nowrap"
                  >
                    {t.ctaJarvis}
                  </button>
                </div>
              </div>

              <div className="lg:col-span-6">
                <CyberGlobe3D />
              </div>
            </section>

            {/* Full-Width 4-Column Enterprise Metrics Strip */}
            <section className="mt-14 grid gap-6 border-y border-slate-200 py-8 sm:grid-cols-2 lg:grid-cols-4 dark:border-slate-800">
              {[
                {value: '15 Modes', label: 'Specialized AI Security Copilot Engines'},
                {value: `${SECURITY_TOOLS.length}`, label: 'Authorized Security Tools Documented'},
                {
                  value: `${CYBER_LABS.length + FORENSICS_DOMAINS.length}`,
                  label: 'Defensive Labs & DFIR Playbooks',
                },
                {value: '< 12 min', label: 'Critical SOC 2.0 Triage Target'},
              ].map((m) => (
                <div key={m.label}>
                  <p className="font-mono text-3xl font-semibold tracking-tight text-slate-900 tabular-nums dark:text-white">
                    {m.value}
                  </p>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{m.label}</p>
                </div>
              ))}
            </section>

            {/* Next-Generation Cybersecurity Ecosystem Grid */}
            <section className="mt-16">
              <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
                <div>
                  <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
                    Next-Generation Cybersecurity Ecosystem
                  </p>
                  <h2 className="mt-1 font-display text-2xl font-semibold tracking-tight text-slate-900 sm:text-3xl dark:text-white">
                    Built for SOC Analysts, Cloud Architects & Researchers
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => navigateTo('dashboard')}
                  className="inline-flex items-center gap-1.5 text-sm font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                >
                  Open SOC 2.0 Command Center
                  <ArrowRight className="h-4 w-4" />
                </button>
              </div>

              <div className="mt-8 grid gap-6 md:grid-cols-2 lg:grid-cols-4">
                {[
                  {
                    icon: <Activity className="h-5 w-5 text-cyan-500" />,
                    title: 'SOC 2.0 Operations',
                    meta: 'Cases · Sigma · YARA · MITRE',
                    desc: 'Reorderable SOC panels, live alert triage, threat hunting queries, and incident case management.',
                    target: 'dashboard' as SectionId,
                  },
                  {
                    icon: <Globe className="h-5 w-5 text-rose-500" />,
                    title: 'Threat Intel 2.0',
                    meta: `${THREAT_ADVISORIES.length} CVEs · CVSS/EPSS`,
                    desc: 'Interactive CVSS v3.1 & EPSS calculator, CISA KEV tracking, CWE/CAPEC, and ransomware feeds.',
                    target: 'threats' as SectionId,
                  },
                  {
                    icon: <HardDrive className="h-5 w-5 text-amber-500" />,
                    title: 'Digital Forensics',
                    meta: `${FORENSICS_DOMAINS.length} DFIR Disciplines`,
                    desc: 'Memory, disk, network, registry, and email forensics with SHA-256 chain-of-custody logging.',
                    target: 'forensics' as SectionId,
                  },
                  {
                    icon: <Cloud className="h-5 w-5 text-sky-500" />,
                    title: 'Cloud Security',
                    meta: `${CLOUD_SECURITY_MODULES.length} Cloud & IaC Modules`,
                    desc: 'Hardening guides for AWS, Azure, GCP, Docker, Kubernetes, Terraform, CI/CD, and Zero Trust.',
                    target: 'cloud' as SectionId,
                  },
                  {
                    icon: <Code2 className="h-5 w-5 text-violet-500" />,
                    title: 'Secure Development',
                    meta: `${SECURE_LANG_GUIDES.length} Languages · SBOM`,
                    desc: 'SAST/DAST/SCA workflows, vulnerable vs patched code across 10 languages, and CycloneDX SBOM.',
                    target: 'securedev' as SectionId,
                  },
                  {
                    icon: <Network className="h-5 w-5 text-emerald-500" />,
                    title: 'Network Security Lab',
                    meta: 'OSI · TLS 1.3 · Firewall',
                    desc: 'Interactive OSI visualizer, TLS 1.3 handshake debugger, firewall rule tester, and Zero-Trust builder.',
                    target: 'netlab' as SectionId,
                  },
                  {
                    icon: <FlaskConical className="h-5 w-5 text-emerald-500" />,
                    title: 'Interactive Cyber Labs',
                    meta: `${CYBER_LABS.length} Labs · XP & Badges`,
                    desc: 'Hands-on labs covering SQLi, XSS, SSRF, JWT, Kubernetes RBAC, YARA, and AI guardrails.',
                    target: 'labs' as SectionId,
                  },
                  {
                    icon: <Terminal className="h-5 w-5 text-cyan-500" />,
                    title: 'Tool Encyclopedia',
                    meta: `${SECURITY_TOOLS.length} Industry Tools`,
                    desc: 'Complete installation, legal use cases, and CLI workflows from Nmap to Ghidra and Zeek.',
                    target: 'tools' as SectionId,
                  },
                ].map((card) => (
                  <button
                    key={card.title}
                    type="button"
                    onClick={() => navigateTo(card.target)}
                    className="group flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 text-left transition-colors hover:border-cyan-500/60 dark:border-slate-800 dark:bg-[#0B1120]"
                  >
                    <div>
                      <div className="flex items-center justify-between gap-2">
                        {card.icon}
                        <span className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {card.meta}
                        </span>
                      </div>
                      <h3 className="mt-4 font-display text-lg font-semibold text-slate-900 dark:text-white">
                        {card.title}
                      </h3>
                      <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                        {card.desc}
                      </p>
                    </div>
                    <span className="mt-5 inline-flex items-center gap-1 text-xs font-semibold text-cyan-600 transition-transform group-hover:translate-x-0.5 dark:text-cyan-400">
                      Open Module
                      <ArrowRight className="h-3.5 w-3.5" />
                    </span>
                  </button>
                ))}
              </div>
            </section>

            {/* Editorial Enterprise Services Banner */}
            <section className="mt-16 grid items-stretch gap-8 overflow-hidden rounded-3xl border border-slate-200 bg-white lg:grid-cols-12 dark:border-slate-800 dark:bg-[#0B1120]">
              <div className="relative lg:col-span-6">
                <img
                  src={ASSETS.socCommand}
                  alt="ALX Security enterprise operations theater"
                  referrerPolicy="no-referrer"
                  className="h-full min-h-[280px] w-full object-cover"
                />
                <div className="absolute inset-0 bg-gradient-to-r from-transparent via-transparent to-black/30" />
              </div>
              <div className="flex flex-col justify-center p-8 lg:col-span-6 lg:p-10">
                <p className="text-xs font-medium text-cyan-600 dark:text-cyan-400">
                  Enterprise Governance · ISO 27001, SOC 2 & NIST CSF 2.0
                </p>
                <h2 className="mt-2 font-display text-2xl font-semibold text-slate-900 sm:text-3xl dark:text-white">
                  Zero-Trust Defense Engineered for Critical Infrastructure
                </h2>
                <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Combine RBAC access governance, 12 native SIEM/SOAR integrations, encrypted
                  analyst workspaces, and continuous Managed Detection & Response to eliminate
                  systemic risk.
                </p>
                <div className="mt-5 grid gap-2 text-xs text-slate-600 sm:grid-cols-2 dark:text-slate-300">
                  {ENTERPRISE_SERVICES.slice(0, 4).map((s) => (
                    <span key={s.id}>
                      <strong className="font-mono text-cyan-600 dark:text-cyan-400">
                        {s.index}.
                      </strong>{' '}
                      {s.title}
                    </span>
                  ))}
                </div>
                <div className="mt-7 flex flex-wrap gap-3">
                  <button
                    type="button"
                    onClick={() => navigateTo('enterprise')}
                    className="rounded-xl bg-slate-900 px-5 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
                  >
                    Enterprise & Integrations
                  </button>
                  <button
                    type="button"
                    onClick={() => navigateTo('academy')}
                    className="rounded-xl border border-slate-200 px-5 py-2.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                  >
                    Cyber Academy 2.0
                  </button>
                </div>
              </div>
            </section>
          </div>
        )}

        {activeSection === 'dashboard' && (
          <SOCCenterSection
            onNavigate={navigateTo}
            onAskJarvis={handleAskJarvis}
            isAuthenticated={Boolean(firebaseUser)}
            initialCases={socCases}
          />
        )}

        {(activeSection === 'forensics' || activeSection === 'cloud') && (
          <ForensicsAndCloudSection view={activeSection} onAskJarvis={handleAskJarvis} />
        )}

        {(activeSection === 'securedev' || activeSection === 'netlab') && (
          <SecureDevAndNetLabSection view={activeSection} onAskJarvis={handleAskJarvis} />
        )}

        {(activeSection === 'news' || activeSection === 'enterprise') && (
          <EnterpriseNewsSection
            view={activeSection}
            isAuthenticated={Boolean(firebaseUser)}
            auditLogs={auditLogs}
            onRecordAudit={handleRecordAudit}
            onAskJarvis={handleAskJarvis}
          />
        )}

        {activeSection === 'labs' && (
          <CyberLabsSection
            completedLabIds={completedLabIds}
            bookmarkedIds={bookmarkedIds}
            selectedLabId={selectedLabId}
            onClearSelectedLab={() => setSelectedLabId(null)}
            onCompleteLab={handleCompleteLab}
            onToggleBookmark={handleToggleBookmark}
          />
        )}

        {activeSection === 'tools' && (
          <ToolLibrarySection
            bookmarkedIds={bookmarkedIds}
            selectedToolId={selectedToolId}
            onClearSelectedTool={() => setSelectedToolId(null)}
            onToggleBookmark={handleToggleBookmark}
          />
        )}

        {activeSection === 'utilities' && <OnlineUtilitiesSection />}

        {(activeSection === 'research' ||
          activeSection === 'threats' ||
          activeSection === 'knowledge') && (
          <IntelligenceSection
            view={activeSection}
            bookmarkedIds={bookmarkedIds}
            onToggleBookmark={handleToggleBookmark}
            onAskJarvis={handleAskJarvis}
          />
        )}

        {(activeSection === 'services' ||
          activeSection === 'academy' ||
          activeSection === 'projects' ||
          activeSection === 'blog' ||
          activeSection === 'profile' ||
          activeSection === 'contact') && (
          <AcademyAndCommunitySection
            view={activeSection}
            user={
              firebaseUser
                ? {
                    uid: firebaseUser.uid,
                    email: firebaseUser.email,
                    displayName: firebaseUser.displayName,
                    photoURL: firebaseUser.photoURL,
                  }
                : null
            }
            xp={xp}
            completedLabIds={completedLabIds}
            bookmarks={bookmarks}
            notes={notes}
            tasks={tasks}
            bookmarkedIds={bookmarkedIds}
            onNavigate={navigateTo}
            onAskJarvis={handleAskJarvis}
            onSignIn={handleSignIn}
            onSignOut={handleSignOut}
            onToggleBookmark={handleToggleBookmark}
            onCreateNote={handleCreateNote}
            onDeleteNote={handleDeleteNote}
            onTasksChange={handleTasksChange}
            onAwardBonusXp={handleAwardBonusXp}
          />
        )}
      </main>

      {/* Enterprise Footer */}
      <footer className="relative z-10 mt-20 border-t border-slate-200 bg-white dark:border-slate-800 dark:bg-[#05070D]">
        <div className="mx-auto max-w-7xl px-6 py-12">
          <div className="grid gap-10 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <div className="flex items-center gap-2">
                <Shield className="h-5 w-5 text-cyan-500" />
                <span className="font-display text-lg font-bold text-slate-900 dark:text-white">
                  ALX Security
                </span>
              </div>
              <p className="mt-3 max-w-sm text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                Enterprise SOC 2.0 platform, 15-mode AI Security Copilot, digital forensics,
                cloud hardening, secure development, and cyber academy. Committed to authorized
                testing and responsible disclosure.
              </p>
              <div className="mt-4">
                <PWAInstallButton />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-8 text-xs sm:grid-cols-3 lg:col-span-5">
              <div>
                <p className="font-semibold text-slate-900 dark:text-white">Operations & Centers</p>
                <ul className="mt-3 space-y-2 text-slate-500 dark:text-slate-400">
                  <li>
                    <button type="button" onClick={() => navigateTo('dashboard')} className="hover:text-cyan-500">
                      SOC 2.0 Operations
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('forensics')} className="hover:text-cyan-500">
                      Digital Forensics
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('cloud')} className="hover:text-cyan-500">
                      Cloud Security
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('securedev')} className="hover:text-cyan-500">
                      Secure Development
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('netlab')} className="hover:text-cyan-500">
                      Network Security Lab
                    </button>
                  </li>
                </ul>
              </div>
              <div>
                <p className="font-semibold text-slate-900 dark:text-white">Intelligence & Learning</p>
                <ul className="mt-3 space-y-2 text-slate-500 dark:text-slate-400">
                  <li>
                    <button type="button" onClick={() => navigateTo('threats')} className="hover:text-cyan-500">
                      Threat Intelligence 2.0
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('news')} className="hover:text-cyan-500">
                      Cyber News Center
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('academy')} className="hover:text-cyan-500">
                      Cyber Academy 2.0
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('labs')} className="hover:text-cyan-500">
                      Interactive Cyber Labs
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('tools')} className="hover:text-cyan-500">
                      Tool Encyclopedia
                    </button>
                  </li>
                </ul>
              </div>
              <div>
                <p className="font-semibold text-slate-900 dark:text-white">Enterprise & Governance</p>
                <ul className="mt-3 space-y-2 text-slate-500 dark:text-slate-400">
                  <li>
                    <button type="button" onClick={() => navigateTo('enterprise')} className="hover:text-cyan-500">
                      RBAC & Integrations
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('profile')} className="hover:text-cyan-500">
                      Encrypted Workspace
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => navigateTo('contact')} className="hover:text-cyan-500">
                      Responsible Disclosure
                    </button>
                  </li>
                  <li>
                    <button type="button" onClick={() => setShortcutsOpen(true)} className="hover:text-cyan-500">
                      Keyboard Shortcuts (?)
                    </button>
                  </li>
                  <li>
                    <a href="mailto:security@alxsecurity.example" className="hover:text-cyan-500">
                      security@alxsecurity.example
                    </a>
                  </li>
                </ul>
              </div>
            </div>

            <div className="lg:col-span-3">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                Threat Intelligence Briefing
              </p>
              <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                Weekly CISA KEV digest and defensive architecture essays.
              </p>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  if (newsletterEmail.trim()) {
                    setNewsletterSubscribed(true);
                    setNewsletterEmail('');
                  }
                }}
                className="mt-3 flex gap-2"
              >
                <input
                  type="email"
                  required
                  value={newsletterEmail}
                  onChange={(e) => setNewsletterEmail(e.target.value)}
                  placeholder="analyst@company.com"
                  className="min-w-0 flex-1 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-100"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300 whitespace-nowrap"
                >
                  Subscribe
                </button>
              </form>
              {newsletterSubscribed && (
                <p className="mt-2 text-xs text-emerald-600 dark:text-emerald-400">
                  Subscribed to weekly defensive intelligence briefings.
                </p>
              )}
              <div className="mt-4 flex items-center gap-4 text-xs text-slate-500 dark:text-slate-400">
                <a href="https://github.com" target="_blank" rel="noopener noreferrer" className="hover:text-cyan-500">
                  GitHub
                </a>
                <a href="https://linkedin.com" target="_blank" rel="noopener noreferrer" className="hover:text-cyan-500">
                  LinkedIn
                </a>
                <a href="https://discord.com" target="_blank" rel="noopener noreferrer" className="hover:text-cyan-500">
                  Discord
                </a>
              </div>
            </div>
          </div>

          <div className="mt-10 flex flex-col items-center justify-between gap-3 border-t border-slate-200 pt-6 text-xs text-slate-500 sm:flex-row dark:border-slate-800 dark:text-slate-400">
            <p>© {new Date().getFullYear()} ALX Security. Authorized Defense & Education Platform.</p>
            <button
              type="button"
              onClick={() => setShortcutsOpen(true)}
              className="inline-flex items-center gap-1.5 font-mono hover:text-cyan-500"
            >
              <Keyboard className="h-3.5 w-3.5" />
              ⌘K Search · ⌘J Jarvis · ? Shortcuts
            </button>
          </div>
        </div>
      </footer>

      {/* Keyboard Shortcuts Reference Modal */}
      {shortcutsOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          onClick={() => setShortcutsOpen(false)}
          role="dialog"
          aria-modal="true"
          aria-label="Keyboard Shortcuts"
        >
          <div
            className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-800 dark:bg-[#0B1120]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                <Keyboard className="h-5 w-5 text-cyan-500" />
                Keyboard Shortcuts
              </h2>
              <button
                type="button"
                onClick={() => setShortcutsOpen(false)}
                aria-label="Close shortcuts dialog"
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <ul className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
              {[
                {keys: '⌘K / Ctrl+K', desc: 'Open Global Search & AI Command Palette'},
                {keys: '⌘J / Ctrl+J', desc: 'Toggle Jarvis 15-Mode AI Security Copilot'},
                {keys: '?', desc: 'Show Keyboard Shortcuts Reference'},
                {keys: 'ESC', desc: 'Close active palette, drawer, or modal'},
              ].map((row) => (
                <li key={row.keys} className="flex items-center justify-between py-2.5">
                  <span className="text-slate-600 dark:text-slate-300">{row.desc}</span>
                  <span className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono font-semibold text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-cyan-300">
                    {row.keys}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* Always-Available Floating Jarvis Launcher (when closed) */}
      {!jarvisOpen && (
        <button
          type="button"
          onClick={() => setJarvisOpen(true)}
          aria-label="Open Jarvis AI Security Copilot"
          className="btn-glow-cyan fixed right-5 bottom-5 z-40 flex items-center gap-2 rounded-full bg-slate-900 px-4 py-3 text-xs font-semibold text-white shadow-xl hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
        >
          <Bot className="h-4 w-4" />
          Ask Jarvis
        </button>
      )}

      <JarvisAssistant
        open={jarvisOpen}
        activeSection={activeSection}
        queuedPrompt={queuedPrompt}
        queuedMode={queuedMode}
        onConsumeQueuedPrompt={() => {
          setQueuedPrompt(null);
          setQueuedMode(null);
        }}
        onClose={() => setJarvisOpen(false)}
        onNavigate={navigateTo}
        onToggleTheme={() => setDarkMode((d) => !d)}
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={navigateTo}
        onOpenJarvis={handleOpenJarvisFromPalette}
        onToggleTheme={() => setDarkMode((d) => !d)}
        onSelectTool={(id) => setSelectedToolId(id)}
        onSelectLab={(id) => setSelectedLabId(id)}
      />

      <OfflineBanner />
    </div>
  );
}
