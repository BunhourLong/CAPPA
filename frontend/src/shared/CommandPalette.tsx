import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type Dispatch,
  type ReactNode,
  type SetStateAction,
} from 'react';
import { useLocation, useNavigate } from 'react-router';

import type { CurrentUser } from '../core/models';
import { useSession } from '../core/session';
import { ALERT_PRESETS, alertIpPath, isEditableTarget } from '../core/shortcuts';
import s from './CommandPalette.module.css';
import { Icon } from './Icons';

export type Command = {
  id?: string;
  label: string;
  hint?: string;
  to?: string;
  onSelect?: () => void;
};

const PaletteContext = createContext({
  isOpen: false,
  shortcutsEnabled: true,
  openPalette: (_trigger?: HTMLElement) => {},
  setDashboardIps: (_ips: string[]) => {},
  setAlertCommands: (_commands: Command[]) => {},
  setShortcutsEnabled: (() => {}) as Dispatch<SetStateAction<boolean>>,
  setChordsSuspended: (_suspended: boolean) => {},
});

export const useCommandPalette = () => useContext(PaletteContext);

const commandKey = (command: Command) => command.id ?? command.to ?? command.label;

const filterCommands = (commands: Command[], query: string) => {
  const needle = query.trim().toLowerCase();
  return commands.filter((command) => command.label.toLowerCase().includes(needle));
};

function PaletteDialog({
  commands,
  opener,
  currentUrl,
  shortcutsEnabled,
  onToggleShortcuts,
  close,
  choose,
}: {
  commands: Command[];
  opener: HTMLElement | null;
  currentUrl: string;
  shortcutsEnabled: boolean;
  onToggleShortcuts: () => void;
  close: () => void;
  choose: (command: Command) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const restoreFocusRef = useRef(true);
  const listId = useId();
  const titleId = useId();
  const [query, setQuery] = useState('');
  const [selectedKey, setSelectedKey] = useState<string | null>(() =>
    commands[0] ? commandKey(commands[0]) : null,
  );
  const results = filterCommands(commands, query);
  const matchedIndex =
    selectedKey === null ? -1 : results.findIndex((command) => commandKey(command) === selectedKey);
  const selected = results.length === 0 ? -1 : matchedIndex >= 0 ? matchedIndex : 0;
  const activeKey = selected >= 0 && results[selected] ? commandKey(results[selected]) : null;

  const pick = (command: Command) => {
    if (command.onSelect || (command.to && command.to !== currentUrl)) {
      restoreFocusRef.current = false;
    }
    choose(command);
  };

  useEffect(() => {
    if (activeKey !== selectedKey) setSelectedKey(activeKey);
  }, [activeKey, selectedKey]);

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    element.showModal();
    search.current?.focus();
    return () => {
      element.close();
      if (!restoreFocusRef.current || !opener) return;
      if (opener.isConnected && !opener.matches(':disabled')) {
        opener.focus();
      } else if (opener !== document.body && opener !== document.documentElement) {
        (
          document.querySelector<HTMLElement>('main[tabindex]') ??
          document.querySelector<HTMLElement>('header button[aria-haspopup="dialog"]')
        )?.focus();
      }
    };
  }, [opener]);

  useEffect(() => {
    if (selected >= 0) {
      document.getElementById(`${listId}-${selected}`)?.scrollIntoView?.({ block: 'nearest' });
    }
  }, [listId, selected]);

  return (
    <dialog
      ref={dialog}
      className={s['palette']}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) close();
      }}
      onKeyDown={(event) => {
        if (event.key === 'Escape' && !event.nativeEvent.isComposing) {
          event.preventDefault();
          close();
        }
      }}
    >
      <div className={s['contents']}>
        <div className={s['heading']}>
          <h2 id={titleId}>Jump to…</h2>
          <button
            type="button"
            className="btn btn--sm"
            aria-pressed={shortcutsEnabled}
            onClick={onToggleShortcuts}
          >
            Shortcuts: {shortcutsEnabled ? 'On' : 'Off'}
          </button>
          <button
            className="btn btn--sm"
            type="button"
            aria-label="Close command palette"
            onClick={close}
          >
            <Icon name="close" />
          </button>
        </div>
        <input
          ref={search}
          className="control"
          role="combobox"
          aria-label="Search views, shortcuts, and IPs"
          aria-autocomplete="list"
          aria-expanded="true"
          aria-controls={listId}
          aria-activedescendant={selected >= 0 ? `${listId}-${selected}` : undefined}
          placeholder="Search views, shortcuts, and IPs"
          autoComplete="off"
          value={query}
          onChange={(event) => {
            const nextQuery = event.target.value;
            const nextResults = filterCommands(commands, nextQuery);
            setQuery(nextQuery);
            setSelectedKey(nextResults[0] ? commandKey(nextResults[0]) : null);
          }}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing || !results.length) return;
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
              event.preventDefault();
              const step = event.key === 'ArrowDown' ? 1 : -1;
              const next = results[(selected + step + results.length) % results.length];
              if (next) setSelectedKey(commandKey(next));
            } else if (event.key === 'Enter') {
              event.preventDefault();
              const command = results[selected];
              if (command) pick(command);
            }
          }}
        />
        <ul id={listId} className={s['results']} role="listbox" aria-label="Commands">
          {results.map((command, position) => (
            <li
              id={`${listId}-${position}`}
              key={commandKey(command)}
              role="option"
              aria-selected={position === selected}
              onClick={() => pick(command)}
            >
              {command.label}
              {command.hint && <kbd aria-hidden="true">{command.hint}</kbd>}
            </li>
          ))}
        </ul>
        {!results.length && (
          <p className={s['empty']} role="status">
            No matching commands.
          </p>
        )}
      </div>
    </dialog>
  );
}

export function CommandPaletteProvider({ children }: { children: ReactNode }) {
  const { user, isAnalyst, logout, signingOut } = useSession();
  const navigate = useNavigate();
  const location = useLocation();
  const [invocation, setInvocation] = useState<{
    user: CurrentUser;
    opener: HTMLElement | null;
  } | null>(null);
  const [ips, setDashboardIps] = useState<string[]>([]);
  const [alertCommands, setAlertCommands] = useState<Command[]>([]);
  const [shortcutsEnabled, setShortcutsEnabled] = useState(true);
  const [chordsSuspended, setChordsSuspended] = useState(false);
  const pendingNavFocusRef = useRef<string | null>(null);
  const open = user !== null && invocation?.user === user;
  const openPalette = useCallback(
    (trigger?: HTMLElement) => {
      if (!user) return;
      pendingNavFocusRef.current = null;
      const active = trigger ?? document.activeElement;
      setInvocation({ user, opener: active instanceof HTMLElement ? active : null });
    },
    [user],
  );
  const close = () => setInvocation(null);

  useEffect(() => {
    if (!user) {
      pendingNavFocusRef.current = null;
      return;
    }
    if (
      pendingNavFocusRef.current === null ||
      open ||
      location.key === pendingNavFocusRef.current
    ) {
      return;
    }
    const active = document.activeElement;
    if (active && active !== document.body && active !== document.documentElement) {
      pendingNavFocusRef.current = null;
      return;
    }
    const target = document.querySelector<HTMLElement>('header button[aria-haspopup="dialog"]');
    if (target) {
      target.focus();
      pendingNavFocusRef.current = null;
    }
  }, [location.key, open, user, alertCommands, ips]);

  useEffect(() => {
    if (!user) return;
    let chordAt: number | null = null;
    const onKey = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing) return;
      const key = event.key.toLowerCase();
      if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && key === 'k') {
        event.preventDefault();
        if (event.repeat) return;
        if (open) setInvocation(null);
        else openPalette();
        return;
      }

      if (event.repeat || open || !shortcutsEnabled || chordsSuspended) return;
      const pending = chordAt !== null && Date.now() - chordAt < 1000;
      chordAt = null;
      if (event.metaKey || event.ctrlKey || event.altKey || isEditableTarget(event.target)) return;
      if (key === 'g') chordAt = Date.now();
      if (pending && (key === 'd' || (key === 'a' && isAnalyst))) {
        event.preventDefault();
        void navigate(key === 'd' ? '/dashboard' : '/alerts');
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [chordsSuspended, isAnalyst, navigate, open, openPalette, shortcutsEnabled, user]);

  const currentUrl = location.pathname + location.search + location.hash;
  const seenTargets = new Set(ips.map(alertIpPath));
  const uniqueAlertCommands = alertCommands.filter((command) => {
    if (!command.to) return true;
    if (seenTargets.has(command.to)) return false;
    seenTargets.add(command.to);
    return true;
  });

  const commands: Command[] = [
    { label: 'Dashboard', to: '/dashboard', ...(shortcutsEnabled ? { hint: 'G D' } : {}) },
    ...(isAnalyst
      ? [
          { label: 'Alerts', to: '/alerts', ...(shortcutsEnabled ? { hint: 'G A' } : {}) },
          ...ALERT_PRESETS,
          ...ips.map((ip) => ({ label: `Alerts for ${ip}`, to: alertIpPath(ip) })),
          ...uniqueAlertCommands,
        ]
      : []),
    ...(signingOut ? [] : [{ label: 'Sign out' }]),
  ];

  return (
    <PaletteContext.Provider
      value={{
        isOpen: open,
        shortcutsEnabled,
        openPalette,
        setDashboardIps,
        setAlertCommands,
        setShortcutsEnabled,
        setChordsSuspended,
      }}
    >
      {children}
      {open && (
        <PaletteDialog
          commands={commands}
          opener={invocation.opener}
          currentUrl={currentUrl}
          shortcutsEnabled={shortcutsEnabled}
          onToggleShortcuts={() => setShortcutsEnabled((on) => !on)}
          close={close}
          choose={(command) => {
            pendingNavFocusRef.current =
              command.to && !command.onSelect && command.to !== currentUrl ? location.key : null;
            close();
            if (command.onSelect) {
              command.onSelect();
              if (command.to) void navigate(command.to);
            } else if (command.to) {
              void navigate(command.to);
            } else {
              void logout();
            }
          }}
        />
      )}
    </PaletteContext.Provider>
  );
}
