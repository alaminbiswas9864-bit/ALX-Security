import React, {useEffect, useState} from 'react';
import {ShieldCheck} from 'lucide-react';

const BOOT_STAGES = [
  'Initializing Security Engine',
  'Loading AI',
  'Connecting Servers',
  'Threat Intelligence',
  'Decrypting Modules',
  'Launching Jarvis',
  'Access Granted',
];

interface BootSequenceProps {
  onComplete: () => void;
}

export const BootSequence: React.FC<BootSequenceProps> = ({onComplete}) => {
  const [progress, setProgress] = useState(0);
  const [fading, setFading] = useState(false);

  useEffect(() => {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (reduced) {
      onComplete();
      return;
    }

    const start = performance.now();
    const totalDuration = 1350;
    let rafId = 0;

    const step = (now: number) => {
      const pct = Math.min(100, Math.round(((now - start) / totalDuration) * 100));
      setProgress(pct);
      if (pct < 100) {
        rafId = requestAnimationFrame(step);
      } else {
        setFading(true);
        window.setTimeout(onComplete, 260);
      }
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [onComplete]);

  const stageIndex = Math.min(
    BOOT_STAGES.length - 1,
    Math.floor((progress / 100) * BOOT_STAGES.length),
  );

  return (
    <div
      className={`fixed inset-0 z-50 flex flex-col items-center justify-center bg-[#05070D] px-6 transition-opacity duration-300 ${
        fading ? 'pointer-events-none opacity-0' : 'opacity-100'
      }`}
      role="status"
      aria-live="polite"
    >
      {/* Subtle architectural binary columns */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 overflow-hidden opacity-[0.06] font-mono text-xs leading-6 text-cyan-400 select-none"
      >
        <div className="grid grid-cols-8 gap-6 p-6 md:grid-cols-16">
          {Array.from({length: 16}).map((_, idx) => (
            <div key={idx} className="break-all">
              {((idx + 1) * 10110101).toString(2).repeat(16)}
            </div>
          ))}
        </div>
      </div>

      <div className="relative z-10 w-full max-w-md rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-8 shadow-2xl">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <p className="font-display text-lg font-semibold tracking-tight text-white">
                ALX Security
              </p>
              <p className="text-xs text-slate-400">Enterprise Defense Workspace</p>
            </div>
          </div>
          <span className="font-mono text-sm font-medium text-cyan-300 tabular-nums">
            {progress}%
          </span>
        </div>

        <div className="mt-6 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className="h-full rounded-full bg-gradient-to-r from-cyan-400 via-emerald-400 to-violet-500 transition-transform duration-75"
            style={{width: `${progress}%`}}
          />
        </div>

        <div className="mt-5 flex items-center justify-between text-xs">
          <span className="font-mono text-slate-200">{BOOT_STAGES[stageIndex]}</span>
          <button
            type="button"
            onClick={onComplete}
            className="text-slate-400 transition-colors hover:text-cyan-300"
          >
            Skip
          </button>
        </div>
      </div>
    </div>
  );
};
