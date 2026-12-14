import React, {useMemo, useState} from 'react';
import {
  Award,
  Bookmark,
  CheckCircle2,
  ChevronRight,
  Clock,
  FlaskConical,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import {ASSETS, CYBER_LABS, type CyberLab, LAB_CATEGORIES} from '../data/platformData';

interface CyberLabsSectionProps {
  completedLabIds: Set<string>;
  bookmarkedIds: Set<string>;
  selectedLabId?: string | null;
  onClearSelectedLab?: () => void;
  onCompleteLab: (lab: CyberLab) => Promise<void>;
  onToggleBookmark: (itemType: string, itemId: string, title: string) => Promise<void>;
}

export const CyberLabsSection: React.FC<CyberLabsSectionProps> = ({
  completedLabIds,
  bookmarkedIds,
  selectedLabId,
  onClearSelectedLab,
  onCompleteLab,
  onToggleBookmark,
}) => {
  const [category, setCategory] = useState<string>('All');
  const [difficulty, setDifficulty] = useState<string>('All');
  const [search, setSearch] = useState('');
  const [activeLab, setActiveLab] = useState<CyberLab | null>(() =>
    selectedLabId ? CYBER_LABS.find((l) => l.id === selectedLabId) ?? null : null,
  );
  const [selectedOption, setSelectedOption] = useState<number | null>(null);
  const [feedback, setFeedback] = useState<{correct: boolean; message: string} | null>(null);
  const [submitting, setSubmitting] = useState(false);

  React.useEffect(() => {
    if (selectedLabId) {
      const found = CYBER_LABS.find((l) => l.id === selectedLabId);
      if (found) {
        setActiveLab(found);
        setSelectedOption(null);
        setFeedback(null);
      }
      onClearSelectedLab?.();
    }
  }, [selectedLabId, onClearSelectedLab]);

  const filteredLabs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return CYBER_LABS.filter((lab) => {
      const matchesCat = category === 'All' || lab.category === category;
      const matchesDiff = difficulty === 'All' || lab.difficulty === difficulty;
      const matchesQuery =
        !q ||
        lab.title.toLowerCase().includes(q) ||
        lab.category.toLowerCase().includes(q) ||
        lab.frameworkRef.toLowerCase().includes(q) ||
        lab.objective.toLowerCase().includes(q);
      return matchesCat && matchesDiff && matchesQuery;
    });
  }, [category, difficulty, search]);

  const totalXpEarned = useMemo(
    () =>
      CYBER_LABS.filter((l) => completedLabIds.has(l.id)).reduce((sum, l) => sum + l.xp, 0),
    [completedLabIds],
  );

  const openLab = (lab: CyberLab) => {
    setActiveLab(lab);
    setSelectedOption(null);
    setFeedback(null);
  };

  const handleVerifyAnswer = async () => {
    if (!activeLab || selectedOption === null) return;
    if (selectedOption === activeLab.correctIndex) {
      setSubmitting(true);
      try {
        await onCompleteLab(activeLab);
        setFeedback({
          correct: true,
          message: `Verified. ${activeLab.explanation}`,
        });
      } finally {
        setSubmitting(false);
      }
    } else {
      setFeedback({
        correct: false,
        message:
          'That approach leaves residual risk. Review the code scenario and select the architecture that removes the root cause.',
      });
    }
  };

  const completionPct = Math.round((completedLabIds.size / CYBER_LABS.length) * 100);

  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      {/* Header & Progress Overview */}
      <div className="grid items-stretch gap-8 lg:grid-cols-12">
        <div className="flex flex-col justify-between lg:col-span-7">
          <div>
            <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
              Interactive Cyber Laboratories
            </p>
            <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
              Hands-On Defensive Engineering Labs
            </h1>
            <p className="mt-3 max-w-2xl text-base leading-relaxed text-slate-600 dark:text-slate-300">
              Audit realistic code snippets, network captures, and security event logs across 24
              cybersecurity disciplines. Verify secure remediations to earn XP and persistent
              analyst badges.
            </p>
          </div>

          <div className="mt-6 grid grid-cols-3 gap-4 border-t border-slate-200 pt-6 dark:border-slate-800">
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Completed Labs</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-slate-900 tabular-nums dark:text-white">
                {completedLabIds.size} / {CYBER_LABS.length}
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Lab XP Earned</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-emerald-600 tabular-nums dark:text-emerald-400">
                {totalXpEarned} XP
              </p>
            </div>
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Mastery Progress</p>
              <p className="mt-1 font-mono text-2xl font-semibold text-cyan-600 tabular-nums dark:text-cyan-400">
                {completionPct}%
              </p>
            </div>
          </div>
        </div>

        <div className="relative overflow-hidden rounded-2xl border border-slate-200 bg-slate-950 lg:col-span-5 dark:border-slate-800">
          <img
            src={ASSETS.cyberLab}
            alt="Precision dark server rack with optical fiber conduits inside ALX cyber lab"
            referrerPolicy="no-referrer"
            className="h-full min-h-[220px] w-full object-cover"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-[#05070D]/90 via-[#05070D]/35 to-transparent" />
          <div className="absolute right-5 bottom-5 left-5">
            <p className="text-xs font-medium text-cyan-300">Authorized Sandbox Curriculum</p>
            <p className="mt-1 font-display text-lg font-semibold text-white">
              OWASP · MITRE ATT&CK · CIS · NIST AI RMF
            </p>
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="mt-10 flex flex-col gap-4 border-y border-slate-200 py-5 dark:border-slate-800">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter labs by topic, CWE, or framework..."
              className="w-full rounded-xl border border-slate-200 bg-white py-2.5 pr-4 pl-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-100"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5 rounded-xl bg-slate-100 p-1 dark:bg-[#0B1120]">
            {['All', 'Beginner', 'Intermediate', 'Advanced', 'Expert'].map((level) => (
              <button
                key={level}
                type="button"
                onClick={() => setDifficulty(level)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  difficulty === level
                    ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
                }`}
              >
                {level}
              </button>
            ))}
          </div>
        </div>

        {/* Category Filter Bar */}
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
          {LAB_CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategory(cat)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                category === cat
                  ? 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-slate-100'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Labs Grid */}
      {filteredLabs.length === 0 ? (
        <div className="mt-10 rounded-2xl border border-slate-200 bg-white p-12 text-center dark:border-slate-800 dark:bg-[#0B1120]">
          <FlaskConical className="mx-auto h-8 w-8 text-slate-400" />
          <p className="mt-3 font-display text-lg font-semibold text-slate-900 dark:text-white">
            No matching interactive labs in this filter
          </p>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Clear the active filter to browse all {CYBER_LABS.length} hands-on labs.
          </p>
          <button
            type="button"
            onClick={() => {
              setCategory('All');
              setDifficulty('All');
              setSearch('');
            }}
            className="mt-4 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div className="mt-8 grid gap-5 md:grid-cols-2 lg:grid-cols-3">
          {filteredLabs.map((lab) => {
            const done = completedLabIds.has(lab.id);
            const isBookmarked = bookmarkedIds.has(`lab:${lab.id}`);
            return (
              <article
                key={lab.id}
                className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 transition-colors hover:border-cyan-500/50 dark:border-slate-800 dark:bg-[#0B1120]"
              >
                <div>
                  <div className="flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="truncate">
                      {lab.category} · {lab.difficulty}
                    </span>
                    <button
                      type="button"
                      onClick={() => onToggleBookmark('lab', lab.id, lab.title)}
                      aria-label={`Bookmark ${lab.title}`}
                      className={`rounded-md p-1 transition-colors ${
                        isBookmarked
                          ? 'text-cyan-500'
                          : 'text-slate-400 hover:text-slate-700 dark:hover:text-slate-200'
                      }`}
                    >
                      <Bookmark className="h-4 w-4" fill={isBookmarked ? 'currentColor' : 'none'} />
                    </button>
                  </div>

                  <h3 className="mt-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
                    {lab.title}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                    {lab.objective}
                  </p>
                </div>

                <div className="mt-6 border-t border-slate-100 pt-4 dark:border-slate-800/80">
                  <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-mono tabular-nums">
                      {lab.xp} XP · {lab.duration}
                    </span>
                    <span className="font-mono">{lab.frameworkRef.split('·')[0].trim()}</span>
                  </div>

                  <button
                    type="button"
                    onClick={() => openLab(lab)}
                    className={`mt-4 flex w-full items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-sm font-medium transition-colors ${
                      done
                        ? 'border border-emerald-500/40 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300'
                        : 'bg-slate-900 text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300'
                    }`}
                  >
                    {done ? (
                      <>
                        <CheckCircle2 className="h-4 w-4" />
                        Completed — Review Lab
                      </>
                    ) : (
                      <>
                        Launch Lab
                        <ChevronRight className="h-4 w-4" />
                      </>
                    )}
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}

      {/* Interactive Lab Modal */}
      {activeLab && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
          onClick={() => setActiveLab(null)}
          role="dialog"
          aria-modal="true"
          aria-label={activeLab.title}
        >
          <div
            className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl sm:p-8 dark:border-slate-800 dark:bg-[#0B1120]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="text-xs font-medium text-cyan-600 dark:text-cyan-400">
                  {activeLab.category} · {activeLab.difficulty} · {activeLab.frameworkRef}
                </p>
                <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
                  {activeLab.title}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setActiveLab(null)}
                aria-label="Close lab"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-800 dark:hover:bg-slate-800 dark:hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-4 flex items-center gap-4 text-xs text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-mono tabular-nums">
                <Award className="h-4 w-4 text-emerald-500" />
                Badge: {activeLab.badge} ({activeLab.xp} XP)
              </span>
              <span className="inline-flex items-center gap-1.5 font-mono">
                <Clock className="h-4 w-4" />
                {activeLab.duration}
              </span>
            </div>

            <div className="mt-6">
              <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                Scenario Artifact
              </p>
              <pre className="mt-2 overflow-x-auto rounded-xl border border-slate-200 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-cyan-200 dark:border-slate-800">
                <code>{activeLab.scenarioCode}</code>
              </pre>
            </div>

            <div className="mt-6">
              <p className="text-sm font-semibold text-slate-900 dark:text-white">
                {activeLab.question}
              </p>
              <div className="mt-3 space-y-2.5">
                {activeLab.options.map((opt, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => {
                      setSelectedOption(idx);
                      setFeedback(null);
                    }}
                    className={`flex w-full items-start gap-3 rounded-xl border p-3.5 text-left text-sm transition-colors ${
                      selectedOption === idx
                        ? 'border-cyan-500 bg-cyan-500/10 text-slate-900 dark:text-white'
                        : 'border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900/60 dark:text-slate-300 dark:hover:border-slate-700'
                    }`}
                  >
                    <span className="mt-0.5 font-mono text-xs font-semibold text-cyan-600 dark:text-cyan-400">
                      {String.fromCharCode(65 + idx)}.
                    </span>
                    <span>{opt}</span>
                  </button>
                ))}
              </div>
            </div>

            {feedback && (
              <div
                className={`mt-5 rounded-xl border p-4 text-sm ${
                  feedback.correct
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200'
                    : 'border-rose-500/40 bg-rose-500/10 text-rose-800 dark:text-rose-200'
                }`}
              >
                <p className="font-medium">{feedback.message}</p>
                {feedback.correct && (
                  <p className="mt-2 flex items-center gap-2 text-xs opacity-90">
                    <ShieldCheck className="h-4 w-4 shrink-0" />
                    Defensive Takeaway: {activeLab.defensiveTakeaway}
                  </p>
                )}
              </div>
            )}

            <div className="mt-6 flex items-center justify-end gap-3 border-t border-slate-200 pt-5 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setActiveLab(null)}
                className="rounded-xl border border-slate-200 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                Close
              </button>
              <button
                type="button"
                disabled={selectedOption === null || submitting}
                onClick={handleVerifyAnswer}
                className="rounded-xl bg-cyan-400 px-5 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {submitting ? 'Verifying...' : 'Verify Remediation'}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
