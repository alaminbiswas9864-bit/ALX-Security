import React, {useEffect, useMemo, useState} from 'react';
import {
  AlertTriangle,
  Bookmark,
  BookOpen,
  Check,
  Copy,
  ExternalLink,
  Search,
  ShieldCheck,
  Terminal,
  Video,
} from 'lucide-react';
import {SECURITY_TOOLS, type SecurityToolEntry, TOOL_CATEGORIES} from '../data/toolsData';

interface ToolLibrarySectionProps {
  bookmarkedIds: Set<string>;
  selectedToolId?: string | null;
  onClearSelectedTool?: () => void;
  onToggleBookmark: (itemType: string, itemId: string, title: string) => Promise<void>;
}

export const ToolLibrarySection: React.FC<ToolLibrarySectionProps> = ({
  bookmarkedIds,
  selectedToolId,
  onClearSelectedTool,
  onToggleBookmark,
}) => {
  const [category, setCategory] = useState<string>('All');
  const [search, setSearch] = useState('');
  const [activeTool, setActiveTool] = useState<SecurityToolEntry>(SECURITY_TOOLS[0]);
  const [copiedCmd, setCopiedCmd] = useState(false);

  useEffect(() => {
    if (selectedToolId) {
      const found = SECURITY_TOOLS.find((t) => t.id === selectedToolId);
      if (found) setActiveTool(found);
      onClearSelectedTool?.();
    }
  }, [selectedToolId, onClearSelectedTool]);

  const filteredTools = useMemo(() => {
    const q = search.trim().toLowerCase();
    return SECURITY_TOOLS.filter((tool) => {
      const matchesCat = category === 'All' || tool.category === category;
      const matchesSearch =
        !q ||
        tool.name.toLowerCase().includes(q) ||
        tool.purpose.toLowerCase().includes(q) ||
        tool.category.toLowerCase().includes(q) ||
        tool.alternatives.some((a) => a.toLowerCase().includes(q));
      return matchesCat && matchesSearch;
    });
  }, [category, search]);

  const copyInstall = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 1800);
    } catch {
      // Clipboard fallback ignored silently
    }
  };

  const isBookmarked = bookmarkedIds.has(`tool:${activeTool.id}`);

  return (
    <section className="mx-auto max-w-7xl px-6 py-12">
      <div className="max-w-3xl">
        <p className="text-sm font-medium text-cyan-600 dark:text-cyan-400">
          Security Tool Encyclopedia
        </p>
        <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-slate-900 sm:text-4xl dark:text-white">
          41 Authorized Security & Defensive Tools
        </h1>
        <p className="mt-3 text-base leading-relaxed text-slate-600 dark:text-slate-300">
          Comprehensive educational reference documenting installation, legal use cases, beginner and
          advanced workflows, common pitfalls, and open-source alternatives. Strictly for authorized
          security testing, research, and defense.
        </p>
      </div>

      {/* Filter Bar */}
      <div className="mt-8 flex flex-col gap-4 border-y border-slate-200 py-5 dark:border-slate-800">
        <div className="relative max-w-md">
          <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search tools (Nmap, Wireshark, Ghidra, YARA, BloodHound...)"
            className="w-full rounded-xl border border-slate-200 bg-white py-2.5 pr-4 pl-10 text-sm text-slate-900 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-100"
          />
        </div>
        <div className="flex items-center gap-1.5 overflow-x-auto pb-1">
          {TOOL_CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategory(cat)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                category === cat
                  ? 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-white'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* Master-Detail Split Layout */}
      <div className="mt-8 grid gap-8 lg:grid-cols-12">
        {/* Left List */}
        <div className="max-h-[760px] space-y-2 overflow-y-auto pr-1 lg:col-span-4">
          {filteredTools.map((tool) => {
            const selected = tool.id === activeTool.id;
            return (
              <button
                key={tool.id}
                type="button"
                onClick={() => setActiveTool(tool)}
                className={`w-full rounded-xl border p-4 text-left transition-colors ${
                  selected
                    ? 'border-cyan-500 bg-cyan-500/10'
                    : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-[#0B1120] dark:hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-display text-sm font-semibold text-slate-900 dark:text-white">
                    {tool.name}
                  </span>
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    {tool.platforms[0]}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{tool.category}</p>
                <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {tool.purpose}
                </p>
              </button>
            );
          })}
          {filteredTools.length === 0 && (
            <div className="rounded-xl border border-slate-200 p-8 text-center text-sm text-slate-500 dark:border-slate-800 dark:text-slate-400">
              No tools match "{search}".
            </div>
          )}
        </div>

        {/* Right Full Documentation Sheet */}
        <div className="rounded-2xl border border-slate-200 bg-white p-6 sm:p-8 lg:col-span-8 dark:border-slate-800 dark:bg-[#0B1120]">
          <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-6 dark:border-slate-800">
            <div>
              <p className="text-xs font-medium text-cyan-600 dark:text-cyan-400">
                {activeTool.category} · {activeTool.platforms.join(' / ')}
              </p>
              <h2 className="mt-1 font-display text-2xl font-semibold text-slate-900 sm:text-3xl dark:text-white">
                {activeTool.name}
              </h2>
              <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                {activeTool.purpose}
              </p>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onToggleBookmark('tool', activeTool.id, activeTool.name)}
                className={`inline-flex items-center gap-1.5 rounded-xl border px-3.5 py-2 text-xs font-medium transition-colors ${
                  isBookmarked
                    ? 'border-cyan-500/50 bg-cyan-500/10 text-cyan-600 dark:text-cyan-300'
                    : 'border-slate-200 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800'
                }`}
              >
                <Bookmark className="h-3.5 w-3.5" fill={isBookmarked ? 'currentColor' : 'none'} />
                {isBookmarked ? 'Saved' : 'Save'}
              </button>
              <a
                href={activeTool.officialWebsite}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                Official Site
                <ExternalLink className="h-3.5 w-3.5" />
              </a>
              <a
                href={activeTool.documentation}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-cyan-400 dark:text-slate-950 dark:hover:bg-cyan-300"
              >
                Docs
                <BookOpen className="h-3.5 w-3.5" />
              </a>
            </div>
          </div>

          {/* Installation Command */}
          <div className="mt-6">
            <div className="flex items-center justify-between">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <Terminal className="h-4 w-4 text-cyan-500" />
                Installation
              </h3>
              <button
                type="button"
                onClick={() => copyInstall(activeTool.installation)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-cyan-500 dark:text-slate-400"
              >
                {copiedCmd ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedCmd ? 'Copied' : 'Copy Command'}
              </button>
            </div>
            <pre className="mt-2 overflow-x-auto rounded-xl bg-slate-950 px-4 py-3 font-mono text-xs text-emerald-300">
              <code>{activeTool.installation}</code>
            </pre>
          </div>

          {/* Beginner & Advanced Guides */}
          <div className="mt-6 grid gap-6 md:grid-cols-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Beginner Workflow
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                {activeTool.beginnerGuide}
              </p>
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Advanced Enterprise Workflow
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                {activeTool.advancedGuide}
              </p>
            </div>
          </div>

          {/* Legal Use Cases & Common Mistakes */}
          <div className="mt-6 grid gap-6 border-t border-slate-200 pt-6 md:grid-cols-2 dark:border-slate-800">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <ShieldCheck className="h-4 w-4 text-emerald-500" />
                Authorized & Legal Use Cases
              </h3>
              <ul className="mt-2.5 space-y-2 text-sm text-slate-600 dark:text-slate-300">
                {activeTool.legalUseCases.map((item, idx) => (
                  <li key={idx} className="leading-relaxed">
                    — {item}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <AlertTriangle className="h-4 w-4 text-amber-500" />
                Common Operational Mistakes
              </h3>
              <ul className="mt-2.5 space-y-2 text-sm text-slate-600 dark:text-slate-300">
                {activeTool.commonMistakes.map((item, idx) => (
                  <li key={idx} className="leading-relaxed">
                    — {item}
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Video Topics & Alternatives */}
          <div className="mt-6 grid gap-6 border-t border-slate-200 pt-6 md:grid-cols-2 dark:border-slate-800">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <Video className="h-4 w-4 text-violet-500" />
                Recommended Video Learning Topics
              </h3>
              <ul className="mt-2 space-y-1.5 text-sm text-slate-600 dark:text-slate-300">
                {activeTool.videoTopics.map((v, idx) => (
                  <li key={idx}>• {v}</li>
                ))}
              </ul>
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Related Alternatives
              </h3>
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
                {activeTool.alternatives.join(' · ')}
              </p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
