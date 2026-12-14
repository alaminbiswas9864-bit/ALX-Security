import React, {useMemo, useState} from 'react';
import {Award, CheckCircle2, Flame, GitBranch, Sparkles, Trophy} from 'lucide-react';
import {ACADEMY_PATHS_2} from '../data/centersData';

interface AcademyUpgradePanelProps {
  xp: number;
  completedLabCount: number;
  onAwardBonusXp: (amount: number, challengeId: string) => void;
  onAskJarvis: (prompt: string, mode?: string) => void;
}

const DAILY_CHALLENGES = [
  {
    id: 'dc-1',
    title: 'Cloud SSRF Metadata Defense',
    question:
      'Which AWS EC2 configuration directly blocks single-request SSRF attempts from reading IAM role credentials at 169.254.169.254?',
    options: [
      'Enforcing IMDSv2 (session token required via PUT header)',
      'Enabling HTTP Keep-Alive on the load balancer',
      'Disabling TLS 1.3 cipher suites',
    ],
    correctIndex: 0,
    xp: 75,
  },
  {
    id: 'dc-2',
    title: 'Phishing-Resistant Authentication',
    question:
      'Why do FIDO2 Passkeys defend against real-time Adversary-in-the-Middle (AiTM) reverse-proxy phishing pages?',
    options: [
      'They rotate SMS codes every 15 seconds',
      'Cryptographic assertions are bound to the exact browser origin domain',
      'They block all VPN IP ranges automatically',
    ],
    correctIndex: 1,
    xp: 75,
  },
];

const LEADERBOARD = [
  {rank: 1, analyst: 'Nadia Al-Mansoor', specialization: 'Cloud & K8s Defense', xp: 6420, badges: 14},
  {rank: 2, analyst: 'Kenji Takahashi', specialization: 'DFIR & Threat Hunting', xp: 5890, badges: 12},
  {rank: 3, analyst: 'Sofia Lindholm', specialization: 'AppSec & Rust eBPF', xp: 5210, badges: 11},
  {rank: 4, analyst: 'Devon Brooks', specialization: 'SOC Tier 3 Detection', xp: 4780, badges: 10},
];

export const AcademyUpgradePanel: React.FC<AcademyUpgradePanelProps> = ({
  xp,
  completedLabCount,
  onAwardBonusXp,
  onAskJarvis,
}) => {
  const [trackFilter, setTrackFilter] = useState<string>('All');
  const [selectedAnswers, setSelectedAnswers] = useState<Record<string, number>>({});
  const [solvedChallenges, setSolvedChallenges] = useState<Set<string>>(() => new Set());
  const [activeSkillNode, setActiveSkillNode] = useState('SOC Detection');

  const filteredPaths = useMemo(
    () => ACADEMY_PATHS_2.filter((p) => trackFilter === 'All' || p.track === trackFilter),
    [trackFilter],
  );

  const userLevel = Math.floor(xp / 400) + 1;

  const submitChallenge = (challenge: (typeof DAILY_CHALLENGES)[number], optionIdx: number) => {
    setSelectedAnswers((prev) => ({...prev, [challenge.id]: optionIdx}));
    if (optionIdx === challenge.correctIndex && !solvedChallenges.has(challenge.id)) {
      const next = new Set(solvedChallenges);
      next.add(challenge.id);
      setSolvedChallenges(next);
      onAwardBonusXp(challenge.xp, challenge.id);
    }
  };

  return (
    <div className="mt-12 space-y-8">
      {/* 18 Learning Paths Catalog */}
      <div className="rounded-3xl border border-slate-200 bg-white p-6 lg:p-8 dark:border-slate-800 dark:bg-[#0B1120]">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <p className="text-xs font-medium text-cyan-600 dark:text-cyan-400">
              Cyber Academy 2.0 · 18 Complete Career Tracks
            </p>
            <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 dark:text-white">
              Structured Learning Paths from Beginner to Security Architect
            </h2>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {['All', 'Foundation', 'Offensive / AppSec', 'Defensive / SOC', 'Engineering & Cloud'].map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTrackFilter(t)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                  trackFilter === t
                    ? 'bg-slate-900 text-white dark:bg-cyan-400 dark:text-slate-950'
                    : 'bg-slate-100 text-slate-600 dark:bg-[#05070D] dark:text-slate-400'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-6 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {filteredPaths.map((path) => (
            <div
              key={path.id}
              className="flex flex-col justify-between rounded-2xl border border-slate-200 p-5 dark:border-slate-800"
            >
              <div>
                <p className="font-mono text-[11px] text-cyan-600 dark:text-cyan-400">
                  {path.track} · {path.level} · {path.xp} XP
                </p>
                <h3 className="mt-1 font-display text-base font-semibold text-slate-900 dark:text-white">
                  {path.title}
                </h3>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  {path.modules} Modules · {path.hours} Hours · {path.certAlignment}
                </p>
                <p className="mt-2.5 text-xs text-slate-600 dark:text-slate-300">
                  Skills: {path.skills.join(' · ')}
                </p>
              </div>
              <button
                type="button"
                onClick={() =>
                  onAskJarvis(
                    `Create a focused 8-week study syllabus for the "${path.title}" path aligned with ${path.certAlignment}, including weekly labs and milestones.`,
                    'career-advisor',
                  )
                }
                className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-cyan-600 hover:underline dark:text-cyan-400"
              >
                <Sparkles className="h-3.5 w-3.5" />
                Generate Study Plan with Jarvis
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Interactive Skill Tree, Daily Challenges & Ethical Leaderboard */}
      <div className="grid gap-6 lg:grid-cols-12">
        {/* Interactive Skill Tree + Daily Challenges */}
        <div className="space-y-6 lg:col-span-7">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h3 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <GitBranch className="h-4 w-4 text-cyan-500" />
              Interactive Cybersecurity Skill Tree
            </h3>
            <div className="mt-4 grid gap-3 sm:grid-cols-3">
              {[
                {node: 'Core Foundations', tier: 'Tier 1', pct: 85, sub: 'Networking · Linux · Python'},
                {node: 'SOC Detection', tier: 'Tier 2', pct: Math.min(100, 45 + completedLabCount * 8), sub: 'SIEM · Sigma · Threat Hunting'},
                {node: 'AppSec & API', tier: 'Tier 2', pct: Math.min(100, 40 + completedLabCount * 7), sub: 'OWASP · SAST · OAuth 2.1'},
                {node: 'Cloud & K8s', tier: 'Tier 3', pct: 62, sub: 'IAM · Zero Trust · OPA'},
                {node: 'DFIR & Malware', tier: 'Tier 3', pct: 54, sub: 'Volatility · YARA · Timelines'},
                {node: 'Security Architect', tier: 'Mastery', pct: Math.min(100, Math.round(xp / 30)), sub: 'NIST CSF · Risk Governance'},
              ].map((s) => (
                <button
                  key={s.node}
                  type="button"
                  onClick={() => setActiveSkillNode(s.node)}
                  className={`rounded-xl border p-3.5 text-left transition-colors ${
                    activeSkillNode === s.node
                      ? 'border-cyan-500 bg-cyan-500/10'
                      : 'border-slate-200 dark:border-slate-800'
                  }`}
                >
                  <p className="font-mono text-[10px] text-cyan-600 dark:text-cyan-400">
                    {s.tier} · {s.pct}%
                  </p>
                  <p className="mt-0.5 text-xs font-semibold text-slate-900 dark:text-white">
                    {s.node}
                  </p>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{s.sub}</p>
                </button>
              ))}
            </div>
          </div>

          {/* Daily Defensive Cyber Challenges */}
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h3 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <Flame className="h-4 w-4 text-amber-500" />
              Daily Cyber Missions (+75 XP Each)
            </h3>
            <div className="mt-4 space-y-4">
              {DAILY_CHALLENGES.map((ch) => {
                const picked = selectedAnswers[ch.id];
                const solved = solvedChallenges.has(ch.id);
                return (
                  <div key={ch.id} className="rounded-xl border border-slate-200 p-4 dark:border-slate-800">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="font-semibold text-cyan-600 dark:text-cyan-400">{ch.title}</span>
                      {solved ? (
                        <span className="inline-flex items-center gap-1 text-emerald-500">
                          <CheckCircle2 className="h-3.5 w-3.5" /> +{ch.xp} XP Claimed
                        </span>
                      ) : (
                        <span className="text-slate-500">+{ch.xp} XP</span>
                      )}
                    </div>
                    <p className="mt-1.5 text-xs text-slate-700 dark:text-slate-300">{ch.question}</p>
                    <div className="mt-3 space-y-1.5">
                      {ch.options.map((opt, idx) => (
                        <button
                          key={opt}
                          type="button"
                          onClick={() => submitChallenge(ch, idx)}
                          className={`w-full rounded-lg border px-3 py-2 text-left text-xs transition-colors ${
                            picked === idx
                              ? idx === ch.correctIndex
                                ? 'border-emerald-500 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                                : 'border-rose-500 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                              : 'border-slate-200 text-slate-700 hover:border-cyan-500/50 dark:border-slate-800 dark:text-slate-300'
                          }`}
                        >
                          {opt}
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Ethical Leaderboard, CTF Progress & Certification Rewards */}
        <div className="space-y-6 lg:col-span-5">
          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h3 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <Trophy className="h-4 w-4 text-amber-500" />
              Global Defender Leaderboard
            </h3>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Your Standing: Level {userLevel} · {xp.toLocaleString()} XP · {completedLabCount} Labs Completed
            </p>
            <div className="mt-4 divide-y divide-slate-100 text-xs dark:divide-slate-800">
              {LEADERBOARD.map((row) => (
                <div key={row.rank} className="flex items-center justify-between py-3">
                  <div>
                    <p className="font-semibold text-slate-900 dark:text-white">
                      #{row.rank} {row.analyst}
                    </p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      {row.specialization} · {row.badges} Badges
                    </p>
                  </div>
                  <span className="font-mono font-semibold text-cyan-600 tabular-nums dark:text-cyan-400">
                    {row.xp.toLocaleString()} XP
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-[#0B1120]">
            <h3 className="flex items-center gap-2 font-display text-lg font-semibold text-slate-900 dark:text-white">
              <Award className="h-4 w-4 text-emerald-500" />
              CTF Progress & Certification Rewards
            </h3>
            <div className="mt-4 space-y-3 text-xs">
              {[
                {name: 'Blue Team SOC Operations CTF', progress: Math.min(100, 35 + completedLabCount * 10), reward: 'ALX Verified Defender Certificate'},
                {name: 'Cloud & Kubernetes Hardening CTF', progress: 60, reward: 'Cloud Sentinel Digital Credential'},
                {name: 'Web & API Zero-Trust Challenge', progress: 45, reward: 'AppSec Architect Badge'},
              ].map((ctf) => (
                <div key={ctf.name}>
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-slate-800 dark:text-slate-200">{ctf.name}</span>
                    <span className="font-mono tabular-nums text-cyan-600 dark:text-cyan-400">
                      {ctf.progress}%
                    </span>
                  </div>
                  <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                    <div className="h-full rounded-full bg-cyan-400" style={{width: `${ctf.progress}%`}} />
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    Reward: {ctf.reward}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
