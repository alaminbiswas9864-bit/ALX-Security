import React, {useEffect, useRef, useState} from 'react';

export const CustomCursor: React.FC = () => {
  const ringRef = useRef<HTMLDivElement | null>(null);
  const dotRef = useRef<HTMLDivElement | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [hovering, setHovering] = useState(false);
  const [ripple, setRipple] = useState(false);

  useEffect(() => {
    const finePointer = window.matchMedia('(pointer: fine)').matches;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!finePointer || reduced) return;
    setEnabled(true);

    let mx = -100;
    let my = -100;
    let rx = -100;
    let ry = -100;
    let rafId = 0;

    const onMove = (e: MouseEvent) => {
      mx = e.clientX;
      my = e.clientY;
      const target = e.target as HTMLElement | null;
      const interactive = Boolean(
        target?.closest('a, button, input, select, textarea, [role="button"]'),
      );
      setHovering(interactive);
    };

    const onDown = () => {
      setRipple(true);
      window.setTimeout(() => setRipple(false), 240);
    };

    const animate = () => {
      rx += (mx - rx) * 0.22;
      ry += (my - ry) * 0.22;
      if (ringRef.current) {
        ringRef.current.style.transform = `translate3d(${rx - 18}px, ${ry - 18}px, 0)`;
      }
      if (dotRef.current) {
        dotRef.current.style.transform = `translate3d(${mx - 3}px, ${my - 3}px, 0)`;
      }
      rafId = requestAnimationFrame(animate);
    };

    window.addEventListener('mousemove', onMove, {passive: true});
    window.addEventListener('mousedown', onDown, {passive: true});
    rafId = requestAnimationFrame(animate);

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mousedown', onDown);
    };
  }, []);

  if (!enabled) return null;

  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-[60] hidden lg:block">
      <div
        ref={ringRef}
        className={`fixed top-0 left-0 h-9 w-9 rounded-full border transition-[width,height,border-color,opacity] duration-150 ${
          ripple
            ? 'scale-125 border-emerald-400/90 opacity-90'
            : hovering
              ? 'scale-110 border-emerald-400/70 opacity-80'
              : 'scale-100 border-cyan-400/45 opacity-60'
        }`}
        style={{
          boxShadow: hovering
            ? '0 0 18px rgba(0, 255, 136, 0.25)'
            : '0 0 14px rgba(0, 229, 255, 0.2)',
        }}
      />
      <div
        ref={dotRef}
        className={`fixed top-0 left-0 h-1.5 w-1.5 rounded-full transition-colors duration-150 ${
          hovering ? 'bg-emerald-400' : 'bg-cyan-300'
        }`}
      />
    </div>
  );
};
