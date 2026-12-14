import React, {useMemo, useState} from 'react';
import {
  ArrowRight,
  Award,
  Bookmark,
  BookOpen,
  CheckCircle2,
  GraduationCap,
  Lock,
  LogIn,
  LogOut,
  Plus,
  Send,
  Shield,
  Trash2,
  User,
  X,
} from 'lucide-react';
import {
  ACADEMY_ROADMAPS,
  ASSETS,
  BLOG_ARTICLES,
  type BlogArticle,
  CERTIFICATIONS,
  CYBER_LABS,
  ENTERPRISE_SERVICES,
  type SectionId,
  SHOWCASE_PROJECTS,
} from '../data/platformData';
import {AcademyUpgradePanel} from './AcademyUpgradePanel';
import {
  PersonalWorkspaceUpgrade,
  type WorkspaceTaskItem,
} from './EnterpriseNewsWorkspaceSection';

export interface UserBookmark {
  id?: number;
  itemType: string;
  itemId: string;
  title: string;
}

export interface UserNote {
  id: number;
  title: string;
  content: string;
  category: string;
  encrypted?: boolean;
}

interface AcademyAndCommunitySectionProps {
  view: 'services' | 'academy' | 'projects' | 'blog' | 'profile' | 'contact';
  user: {uid: string; email: string | null; displayName: string | null; photoURL: string | null} | null;
  xp: number;
  completedLabIds: Set<string>;
  bookmarks: UserBookmark[];
  notes: UserNote[];
  tasks: WorkspaceTaskItem[];
  bookmarkedIds: Set<string>;
  onNavigate: (section: SectionId) => void;
  onAskJarvis: (prompt: string, mode?: string) => void;
  onSignIn: () => Promise<void>;
  onSignOut: () => Promise<void>;
  onToggleBookmark: (itemType: string, itemId: string, title: string) => Promise<void>;
  onCreateNote: (
    title: string,
    content: string,
    category: string,
    encrypted?: boolean,
  ) => Promise<void>;
  onDeleteNote: (id: number) => Promise<void>;
  onTasksChange: (tasks: WorkspaceTaskItem[]) => void;
  onAwardBonusXp: (amount: number, challengeId: string) => void;
}

export const AcademyAndCommunitySection: React.FC<AcademyAndCommunitySectionProps> = ({
  view,
  user,
  xp,
  completedLabIds,
  bookmarks,
  notes,
  tasks,
  bookmarkedIds,
  onNavigate,
  onAskJarvis,
  onSignIn,
  onSignOut,
  onToggleBookmark,
  onCreateNote,
  onDeleteNote,
  onTasksChange,
  onAwardBonusXp,
}) => {
  // Academy filters
  const [trackFilter, setTrackFilter] = useState<string>('All');
  const [certFilter, setCertFilter] = useState<string>('All');

  // Blog state
  const [blogCat, setBlogCat] = useState<string>('All');
  const [activeArticle, setActiveArticle] = useState<BlogArticle | null>(null);

  // Notes state
  const [noteTitle, setNoteTitle] = useState('');
  const [noteContent, setNoteContent] = useState('');
  const [noteCategory, setNoteCategory] = useState('Research');
  const [savingNote, setSavingNote] = useState(false);

  // Contact / Assessment form state
  const [formState, setFormState] = useState({
    name: '',
    email: '',
    organization: '',
    serviceType: 'Enterprise Security Assessment',
    scope: '',
  });
  const [formStatus, setFormStatus] = useState<{ok: boolean; msg: string} | null>(null);
  const [submittingForm, setSubmittingForm] = useState(false);

  const filteredRoadmaps = useMemo(() => {
    if (trackFilter === 'All') return ACADEMY_ROADMAPS;
    return ACADEMY_ROADMAPS.filter((r) => r.track === trackFilter);
  }, [trackFilter]);

  const filteredCerts = useMemo(() => {
    if (certFilter === 'All') return CERTIFICATIONS;
    return CERTIFICATIONS.filter((c) => c.level === certFilter);
  }, [certFilter]);

  const filteredArticles = useMemo(() => {
    if (blogCat === 'All') return BLOG_ARTICLES;
    return BLOG_ARTICLES.filter((a) => a.category === blogCat);
  }, [blogCat]);

  const earnedBadges = useMemo(
    () => CYBER_LABS.filter((l) => completedLabIds.has(l.id)),
    [completedLabIds],
  );

  const analystRank =
    xp >= 1500
      ? 'Principal Security Architect'
      : xp >= 800
        ? 'Senior Threat Hunter'
        : xp >= 400
          ? 'SOC Defense Engineer'
          : 'Security Researcher';

  const handleNoteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteTitle.trim() || !noteContent.trim()) return;
    setSavingNote(true);
    try {
      await onCreateNote(noteTitle.trim(), noteContent.trim(), noteCategory);
      setNoteTitle('');
      setNoteContent('');
    } finally {
      setSavingNote(false);
    }
  };

  const handleAssessmentSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormStatus(null);
    setSubmittingForm(true);
    try {
      const res = await fetch('/api/assessments', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(formState),
      });
      const data = await res.json();
      if (!res.ok) {
        setFormStatus({ok: false, msg: data.error || 'Could not submit request.'});
      } else {
        setFormStatus({
          ok: true,
          msg: 'Assessment request logged. Our architecture team will respond within one business day.',
        });
        setFormState({
          name: '',
          email: '',
          organization: '',
          serviceType: 'Enterprise Security Assessment',
          scope: '',
        });
      }
    } catch {
      setFormStatus({ok: false, msg: 'Network error while submitting request.'});
    } finally {
      setSubmittingForm(false);
    }
  };

  // SERVICES VIEW
  if (view === 'services') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="relative overflow-hidden rounded-3xl border border-slate-200 bg-[#05070D] dark:border-slate-800">
          <img
            src={ASSETS.socCommand}
            alt="ALX Security global enterprise operations theater"
            referrerPolicy="no-referrer"
            className="h-72 w-full object-cover opacity-70 sm:h-80"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-[#05070D] via-[#05070D]/60 to-transparent" />
          <div className="absolute right-8 bottom-8 left-8 max-w-3xl">
            <p className="text-sm font-medium text-cyan-300">Enterprise Advisory & Engineering</p>
            <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
              End-to-End Cybersecurity Services for Global Organizations
            </h1>
            <p className="mt-2 text-sm leading-relaxed text-slate-300 sm:text-base">
              Built on Zero-Trust engineering, continuous SOC telemetry, and authorized assurance
              testing aligned to NIST, ISO 27001, and OWASP standards.
            </p>
          </div>
        </div>

        <div className="mt-10 grid gap-6 md:grid-cols-2 lg:grid-cols-3">
          {ENTERPRISE_SERVICES.map((svc) => (
            <article
              key={svc.id}
              className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]"
            >
              <div>
                <p className="font-mono text-xs text-cyan-600 dark:text-cyan-400">
                  {svc.index}. {svc.compliance}
                </p>
                <h2 className="mt-2 font-display text-xl font-semibold text-slate-900 dark:text-white">
                  {svc.title}
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  {svc.summary}
                </p>
                <ul className="mt-4 space-y-1.5 border-t border-slate-100 pt-4 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-300">
                  {svc.deliverables.map((d, i) => (
                    <li key={i}>— {d}</li>
                  ))}
                </ul>
              </div>
              <div className="mt-6 flex items-center justify-between border-t border-slate-100 pt-4 text-xs dark:border-slate-800">
                <span className="font-mono text-emerald-600 dark:text-emerald-400">{svc.sla}</span>
                <button
                  type="button"
                  onClick={() => onNavigate('contact')}
                  className="inline-flex items-center gap-1 font-medium text-slate-900 hover:text-cyan-600 dark:text-white dark:hover:text-cyan-400"
                >
                  Scope Engagement
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>
    );
  }

  // ACADEMY & CERTIFICATIONS VIEW
  if (view === 'academy') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="max-w-3xl">
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            ALX Cyber Academy
          </p>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            Structured Career Roadmaps & Industry Certifications
          </h1>
          <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-300">
            Role-aligned curricula spanning Networking, Linux, Python, Cloud, SOC Defense, Digital
            Forensics, Purple Team, and Security Architecture—paired with TryHackMe, Hack The Box,
            and certification milestones.
          </p>
        </div>

        {/* Roadmaps */}
        <div className="mt-8 flex flex-wrap items-center justify-between gap-4 border-y border-slate-200 py-4 dark:border-slate-800">
          <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
            Learning Roadmaps
          </h2>
          <div className="flex flex-wrap gap-1.5">
            {['All', 'Foundation', 'Defensive', 'Offensive (Authorized)', 'Engineering'].map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTrackFilter(t)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  trackFilter === t
                    ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                    : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-6 grid gap-5 md:grid-cols-2">
          {filteredRoadmaps.map((rm) => (
            <article
              key={rm.id}
              className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]"
            >
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {rm.track} · {rm.level} · {rm.duration}
                </p>
                <h3 className="mt-1.5 font-display text-lg font-semibold text-slate-900 dark:text-white">
                  {rm.title}
                </h3>
                <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">{rm.summary}</p>
                <ol className="mt-4 grid gap-1.5 text-xs text-slate-600 sm:grid-cols-2 dark:text-slate-300">
                  {rm.modules.map((m, idx) => (
                    <li key={m}>
                      <span className="font-mono text-cyan-600 dark:text-cyan-400">0{idx + 1}.</span>{' '}
                      {m}
                    </li>
                  ))}
                </ol>
              </div>
              <div className="mt-5 space-y-1 border-t border-slate-100 pt-4 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <p>
                  <strong className="text-slate-700 dark:text-slate-200">TryHackMe:</strong>{' '}
                  {rm.tryHackMe}
                </p>
                <p>
                  <strong className="text-slate-700 dark:text-slate-200">Hack The Box:</strong>{' '}
                  {rm.hackTheBox}
                </p>
                <div className="pt-2">
                  <button
                    type="button"
                    onClick={() =>
                      onAskJarvis(
                        `Build a week-by-week study schedule for the ${rm.title} track including hands-on lab milestones.`,
                        'learning-tutor',
                      )
                    }
                    className="font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                  >
                    Ask Jarvis for Study Plan
                  </button>
                </div>
              </div>
            </article>
          ))}
        </div>

        {/* Certifications */}
        <div className="mt-14 flex flex-wrap items-center justify-between gap-4 border-y border-slate-200 py-4 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <GraduationCap className="h-5 w-5 text-cyan-500" />
            <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-white">
              Global Security Certifications
            </h2>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {['All', 'Entry', 'Intermediate', 'Advanced', 'Expert'].map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => setCertFilter(lvl)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  certFilter === lvl
                    ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                    : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white'
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {filteredCerts.map((cert) => (
            <div
              key={cert.id}
              className="rounded-2xl border border-slate-200 bg-white p-5 transition-colors hover:border-cyan-500/50 dark:border-slate-800 dark:bg-[#0B1120]"
            >
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {cert.vendor} · {cert.level} · <span className="font-mono">{cert.code}</span>
              </p>
              <h3 className="mt-1.5 font-display text-base font-semibold text-slate-900 dark:text-white">
                {cert.name}
              </h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {cert.focus}
              </p>
              <p className="mt-3 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Renewal: {cert.renewal}
              </p>
            </div>
          ))}
        </div>

        {/* Academy 2.0: 18 Learning Paths, Skill Tree, Daily Challenges & Global Leaderboard */}
        <AcademyUpgradePanel
          xp={xp}
          completedLabCount={completedLabIds.size}
          onAwardBonusXp={onAwardBonusXp}
          onAskJarvis={onAskJarvis}
        />
      </section>
    );
  }

  // PROJECTS SHOWCASE VIEW
  if (view === 'projects') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="max-w-3xl">
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Engineering Portfolio
          </p>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            Interactive Security Modules & Research Projects
          </h1>
          <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-300">
            Every system showcased below is operational inside the ALX Security ecosystem. Select
            any module to launch it directly.
          </p>
        </div>

        <div className="mt-10 grid gap-6 md:grid-cols-2 lg:grid-cols-3">
          {SHOWCASE_PROJECTS.map((proj) => (
            <article
              key={proj.id}
              className="group flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 transition-transform duration-200 hover:-translate-y-1 hover:border-cyan-500/60 dark:border-slate-800 dark:bg-[#0B1120]"
            >
              <div>
                <p className="text-xs font-medium text-cyan-600 dark:text-cyan-400">
                  {proj.category} · {proj.metrics}
                </p>
                <h2 className="mt-2 font-display text-xl font-semibold text-slate-900 dark:text-white">
                  {proj.title}
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  {proj.summary}
                </p>
              </div>
              <div className="mt-6 flex items-center justify-between border-t border-slate-100 pt-4 dark:border-slate-800">
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {proj.stack}
                </span>
                <button
                  type="button"
                  onClick={() => onNavigate(proj.targetSection)}
                  className="inline-flex items-center gap-1 text-xs font-semibold text-slate-900 group-hover:text-cyan-500 dark:text-white"
                >
                  Open
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </article>
          ))}
        </div>
      </section>
    );
  }

  // BLOG VIEW
  if (view === 'blog') {
    const categories = ['All', 'Cloud', 'AI', 'Linux', 'Threat Intelligence', 'Career', 'Networking'];
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="max-w-3xl">
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Security Engineering Journal
          </p>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            Technical Essays, Briefings & Architecture Tutorials
          </h1>
        </div>

        <div className="mt-8 flex flex-wrap gap-1.5 border-y border-slate-200 py-4 dark:border-slate-800">
          {categories.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setBlogCat(cat)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                blogCat === cat
                  ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                  : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>

        <div className="mt-8 grid gap-6 md:grid-cols-2 lg:grid-cols-3">
          {filteredArticles.map((art) => {
            const saved = bookmarkedIds.has(`article:${art.id}`);
            return (
              <article
                key={art.id}
                className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]"
              >
                <div>
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span>
                      {art.category} · {art.date} · {art.readTime}
                    </span>
                    <button
                      type="button"
                      onClick={() => onToggleBookmark('article', art.id, art.title)}
                      aria-label={`Bookmark ${art.title}`}
                      className={saved ? 'text-cyan-500' : 'text-slate-400 hover:text-slate-700 dark:hover:text-white'}
                    >
                      <Bookmark className="h-4 w-4" fill={saved ? 'currentColor' : 'none'} />
                    </button>
                  </div>
                  <h2 className="mt-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                    {art.title}
                  </h2>
                  <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                    {art.excerpt}
                  </p>
                </div>
                <div className="mt-6 flex items-center justify-between border-t border-slate-100 pt-4 text-xs dark:border-slate-800">
                  <span className="text-slate-500 dark:text-slate-400">{art.author}</span>
                  <button
                    type="button"
                    onClick={() => setActiveArticle(art)}
                    className="inline-flex items-center gap-1 font-semibold text-cyan-600 hover:underline dark:text-cyan-400"
                  >
                    Read Article
                    <BookOpen className="h-3.5 w-3.5" />
                  </button>
                </div>
              </article>
            );
          })}
        </div>

        {activeArticle && (
          <div
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
            onClick={() => setActiveArticle(null)}
            role="dialog"
            aria-modal="true"
          >
            <div
              className="max-h-[88vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-slate-200 bg-white p-6 sm:p-8 dark:border-slate-800 dark:bg-[#0B1120]"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="text-xs text-cyan-600 dark:text-cyan-400">
                    {activeArticle.category} · {activeArticle.date} · {activeArticle.readTime}
                  </p>
                  <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
                    {activeArticle.title}
                  </h2>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    By {activeArticle.author}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveArticle(null)}
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
              <div className="mt-6 space-y-4 text-sm leading-relaxed text-slate-700 dark:text-slate-300">
                {activeArticle.content.map((p, i) => (
                  <p key={i}>{p}</p>
                ))}
              </div>
            </div>
          </div>
        )}
      </section>
    );
  }

  // USER PROFILE & WORKSPACE VIEW
  if (view === 'profile') {
    return (
      <section className="mx-auto max-w-7xl px-6 py-12">
        <div className="flex flex-col gap-6 rounded-2xl border border-slate-200 bg-white p-6 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex items-center gap-4">
            {user?.photoURL ? (
              <img
                src={user.photoURL}
                alt={user.displayName || 'Analyst profile'}
                referrerPolicy="no-referrer"
                className="h-14 w-14 rounded-2xl border border-slate-200 object-cover dark:border-slate-700"
              />
            ) : (
              <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-cyan-500/15 text-cyan-600 dark:text-cyan-400">
                <User className="h-7 w-7" />
              </div>
            )}
            <div>
              <h1 className="font-display text-2xl font-semibold text-slate-900 dark:text-white">
                {user ? user.displayName || user.email : 'Guest Security Analyst'}
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {analystRank} ·{' '}
                {user
                  ? 'Synced with Cloud Account'
                  : 'Sign in with Google to persist labs, badges, bookmarks, and notes across devices'}
              </p>
            </div>
          </div>

          <div>
            {user ? (
              <button
                type="button"
                onClick={onSignOut}
                className="inline-flex items-center gap-2 rounded-xl border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <LogOut className="h-4 w-4" />
                Sign Out
              </button>
            ) : (
              <button
                type="button"
                onClick={onSignIn}
                className="inline-flex items-center gap-2 rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
              >
                <LogIn className="h-4 w-4" />
                Sign In with Google
              </button>
            )}
          </div>
        </div>

        {/* Stats Strip */}
        <div className="mt-6 grid gap-4 sm:grid-cols-4">
          {[
            {label: 'Total XP', val: `${xp} XP`},
            {label: 'Completed Labs', val: `${completedLabIds.size} / ${CYBER_LABS.length}`},
            {label: 'Earned Badges', val: String(earnedBadges.length)},
            {label: 'Saved Items & Notes', val: String(bookmarks.length + notes.length)},
          ].map((stat) => (
            <div
              key={stat.label}
              className="rounded-2xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#0B1120]"
            >
              <p className="text-xs text-slate-500 dark:text-slate-400">{stat.label}</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
                {stat.val}
              </p>
            </div>
          ))}
        </div>

        <div className="mt-8 grid gap-8 lg:grid-cols-12">
          {/* Badges & Bookmarks */}
          <div className="space-y-6 lg:col-span-6">
            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                <Award className="h-5 w-5 text-emerald-500" />
                Earned Lab Badges & Certificates
              </h2>
              {earnedBadges.length === 0 ? (
                <div className="mt-4 text-sm text-slate-500 dark:text-slate-400">
                  Complete your first interactive lab to unlock analyst badges.{' '}
                  <button
                    type="button"
                    onClick={() => onNavigate('labs')}
                    className="font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                  >
                    Explore Labs
                  </button>
                </div>
              ) : (
                <div className="mt-4 grid gap-3 sm:grid-cols-2">
                  {earnedBadges.map((lab) => (
                    <div
                      key={lab.id}
                      className="flex items-center gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-3"
                    >
                      <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-500" />
                      <div className="min-w-0">
                        <p className="truncate text-xs font-semibold text-slate-900 dark:text-white">
                          {lab.badge}
                        </p>
                        <p className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                          {lab.category} · {lab.xp} XP
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
              <h2 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                <Bookmark className="h-5 w-5 text-cyan-500" />
                Saved Bookmarks
              </h2>
              {bookmarks.length === 0 ? (
                <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">
                  Bookmark labs, tools, CVEs, or research articles to build your personal reference library.
                </p>
              ) : (
                <ul className="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
                  {bookmarks.map((bm) => (
                    <li key={`${bm.itemType}:${bm.itemId}`} className="flex items-center justify-between gap-3 py-2.5 text-sm">
                      <div className="min-w-0">
                        <p className="truncate font-medium text-slate-900 dark:text-white">{bm.title}</p>
                        <p className="text-xs capitalize text-slate-500 dark:text-slate-400">{bm.itemType}</p>
                      </div>
                      <button
                        type="button"
                        onClick={() => onToggleBookmark(bm.itemType, bm.itemId, bm.title)}
                        className="text-xs text-slate-400 hover:text-rose-500"
                      >
                        Remove
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Quick Notes */}
          <div className="rounded-2xl border border-slate-200 bg-white p-6 lg:col-span-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-white">
              Analyst Field Notes
            </h2>
            <form onSubmit={handleNoteSubmit} className="mt-4 space-y-3">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={noteTitle}
                  onChange={(e) => setNoteTitle(e.target.value)}
                  placeholder="Note title (e.g. Kerberoasting Event 4769 Filter)"
                  className="flex-1 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-sm text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
                />
                <select
                  value={noteCategory}
                  onChange={(e) => setNoteCategory(e.target.value)}
                  className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200"
                >
                  <option value="Research">Research</option>
                  <option value="SOC Playbook">SOC Playbook</option>
                  <option value="Lab Notes">Lab Notes</option>
                  <option value="Commands">Commands</option>
                </select>
              </div>
              <textarea
                rows={3}
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Write detection queries, remediation checklists, or command references..."
                className="w-full rounded-xl border border-slate-200 bg-slate-50 p-3 text-sm text-slate-900 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
              <button
                type="submit"
                disabled={savingNote || !noteTitle.trim() || !noteContent.trim()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-45 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
              >
                <Plus className="h-3.5 w-3.5" />
                {savingNote ? 'Saving...' : 'Save Note'}
              </button>
            </form>

            <div className="mt-6 space-y-3 border-t border-slate-100 pt-5 dark:border-slate-800">
              {notes.length === 0 ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  No field notes saved yet. Capture your first study or investigation note above.
                </p>
              ) : (
                notes.map((n) => (
                  <div
                    key={n.id}
                    className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-slate-950/60"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="flex items-center gap-1.5 text-sm font-semibold text-slate-900 dark:text-white">
                          {(n.encrypted || n.content.startsWith('E2E::')) && (
                            <Lock className="h-3.5 w-3.5 text-emerald-500" />
                          )}
                          {n.title}
                        </p>
                        <p className="text-[11px] text-cyan-600 dark:text-cyan-400">
                          {n.category}
                          {(n.encrypted || n.content.startsWith('E2E::')) ? ' · AES-256-GCM E2E Encrypted' : ''}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => onDeleteNote(n.id)}
                        aria-label={`Delete note ${n.title}`}
                        className="text-slate-400 hover:text-rose-500"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                    <p className="mt-2 break-all whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                      {n.content}
                    </p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Personal Workspace 2.0: Study Planner, Task Manager, E2E Markdown Vault & Cheat Sheets */}
        <PersonalWorkspaceUpgrade
          isAuthenticated={Boolean(user)}
          tasks={tasks}
          onTasksChange={onTasksChange}
          onCreateEncryptedNote={(title, content, category, encrypted) =>
            onCreateNote(title, content, category, encrypted)
          }
          notesCount={notes.length}
          bookmarksCount={bookmarks.length}
        />
      </section>
    );
  }

  // CONTACT & SECURITY ASSESSMENT VIEW
  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      <div className="grid gap-10 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
            Enterprise Advisory & Contact
          </p>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
            Schedule a Security Assessment
          </h1>
          <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-300">
            Connect with ALX Security architects to scope Zero-Trust architecture reviews,
            authorized application assessments, or 24/7 managed detection onboarding.
          </p>

          <div className="mt-8 space-y-4 border-t border-slate-200 pt-6 text-sm dark:border-slate-800">
            <div>
              <h2 className="flex items-center gap-2 font-semibold text-slate-900 dark:text-white">
                <Shield className="h-4 w-4 text-emerald-500" />
                Responsible Disclosure Policy
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                ALX Security supports safe-harbor coordinated vulnerability disclosure aligned with
                ISO/IEC 29147. Report suspected platform issues responsibly via
                security@alxsecurity.example with full reproduction steps.
              </p>
            </div>
            <div>
              <p className="text-xs font-medium text-slate-900 dark:text-white">Global SOC Desks</p>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
                Singapore (AP-SE1) · San Francisco (US-W1) · Frankfurt (EU-C1)
              </p>
            </div>
          </div>
        </div>

        <form
          onSubmit={handleAssessmentSubmit}
          className="rounded-2xl border border-slate-200 bg-white p-6 sm:p-8 lg:col-span-7 dark:border-slate-800 dark:bg-[#0B1120]"
        >
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Full Name
              </label>
              <input
                type="text"
                required
                value={formState.name}
                onChange={(e) => setFormState({...formState, name: e.target.value})}
                placeholder="Jordan Rivera"
                className="mt-1.5 w-full rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Work Email
              </label>
              <input
                type="email"
                required
                value={formState.email}
                onChange={(e) => setFormState({...formState, email: e.target.value})}
                placeholder="jordan@enterprise.com"
                className="mt-1.5 w-full rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <div>
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Organization
              </label>
              <input
                type="text"
                required
                value={formState.organization}
                onChange={(e) => setFormState({...formState, organization: e.target.value})}
                placeholder="Meridian Cloud Systems"
                className="mt-1.5 w-full rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                Engagement Type
              </label>
              <select
                value={formState.serviceType}
                onChange={(e) => setFormState({...formState, serviceType: e.target.value})}
                className="mt-1.5 w-full rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              >
                <option>Enterprise Security Assessment</option>
                <option>Zero-Trust Architecture Engineering</option>
                <option>24/7 Managed Detection & Response</option>
                <option>Authorized Web & API Penetration Test</option>
                <option>Cloud & Kubernetes Hardening</option>
                <option>AI & LLM Security Audit</option>
              </select>
            </div>
          </div>

          <div className="mt-4">
            <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
              Scope & Timeline
            </label>
            <textarea
              rows={4}
              required
              value={formState.scope}
              onChange={(e) => setFormState({...formState, scope: e.target.value})}
              placeholder="Describe target environments, compliance frameworks (SOC 2, ISO 27001, PCI DSS), and desired timeline..."
              className="mt-1.5 w-full rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-sm text-slate-900 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>

          {formStatus && (
            <div
              className={`mt-4 rounded-xl border p-3.5 text-xs ${
                formStatus.ok
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300'
              }`}
            >
              {formStatus.msg}
            </div>
          )}

          <button
            type="submit"
            disabled={submittingForm}
            className="btn-glow-cyan mt-6 inline-flex items-center gap-2 rounded-xl bg-cyan-400 px-6 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-300 disabled:opacity-50"
          >
            <Send className="h-4 w-4" />
            {submittingForm ? 'Submitting...' : 'Submit Assessment Request'}
          </button>
        </form>
      </div>
    </section>
  );
};
