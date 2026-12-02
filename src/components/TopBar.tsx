import React from 'react';

export type AppView = 'debugger' | 'encoder' | 'keys' | 'reference';

interface TopBarProps {
  activeView: AppView;
  onSelectView: (view: AppView) => void;
  onGenerateToken: () => void;
}

const NAV_ITEMS: Array<{ id: AppView; label: string }> = [
  { id: 'debugger', label: 'Debugger' },
  { id: 'encoder', label: 'Encoder' },
  { id: 'keys', label: 'Keys & JWKS' },
  { id: 'reference', label: 'Reference' },
];

export const TopBar: React.FC<TopBarProps> = ({
  activeView,
  onSelectView,
  onGenerateToken,
}) => {
  return (
    <header className="border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0F172A]">
      <div className="max-w-[1360px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
        <a
          href="#debugger"
          onClick={(e) => {
            e.preventDefault();
            onSelectView('debugger');
          }}
          className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-600 rounded"
        >
          JWT Local
        </a>

        <nav
          aria-label="Primary navigation"
          className="hidden md:flex items-center gap-7"
        >
          {NAV_ITEMS.map((item) => {
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectView(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`relative py-5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-600 rounded-sm cursor-pointer ${
                  isActive
                    ? 'text-slate-950 dark:text-white'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                {item.label}
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-0 bottom-0 h-0.5 bg-slate-900 dark:bg-sky-400"
                  />
                )}
              </button>
            );
          })}
        </nav>

        <div className="shrink-0">
          <button
            type="button"
            onClick={onGenerateToken}
            className="px-4 py-2 text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 dark:bg-sky-500 dark:hover:bg-sky-400 dark:text-slate-950 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-sky-600 dark:focus-visible:ring-offset-slate-900"
          >
            Generate Token
          </button>
        </div>
      </div>

      {/* Mobile navigation strip so all 4 links remain fully legible at 390px */}
      <nav
        aria-label="Mobile navigation"
        className="md:hidden border-t border-slate-100 dark:border-slate-800/80 px-4 flex items-center justify-between gap-2 overflow-x-auto"
      >
        {NAV_ITEMS.map((item) => {
          const isActive = activeView === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectView(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`relative py-2.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                isActive
                  ? 'text-slate-950 dark:text-white'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {item.label}
              {isActive && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 bottom-0 h-0.5 bg-slate-900 dark:bg-sky-400"
                />
              )}
            </button>
          );
        })}
      </nav>
    </header>
  );
};
