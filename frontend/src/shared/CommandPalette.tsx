import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { useNavigate } from 'react-router';

import type { CurrentUser } from '../core/models';
import { useSession } from '../core/session';
import { ALERT_PRESETS, alertIpPath, isEditableTarget } from '../core/shortcuts';
import s from './CommandPalette.module.css';
import { Icon } from './Icons';

const PaletteContext = createContext({
  openPalette: (_trigger?: HTMLElement) => {},
  setDashboardIps: (_ips: string[]) => {},
});

export const useCommandPalette = () => useContext(PaletteContext);

type Command = { label: string; hint?: string; to?: string };

function PaletteDialog({
  commands,
  opener,
  close,
  choose,
}: {
  commands: Command[];
  opener: HTMLElement | null;
  close: () => void;
  choose: (command: Command) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const listId = useId();
  const titleId = useId();
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const results = commands.filter((command) =>
    command.label.toLowerCase().includes(query.trim().toLowerCase()),
  );
  const selected = Math.min(index, results.length - 1);

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    element.showModal();
    search.current?.focus();
    return () => {
      element.close();
      opener?.focus();
    };
  }, [opener]);

  useEffect(() => {
    document.getElementById(`${listId}-${selected}`)?.scrollIntoView?.({ block: 'nearest' });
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
            setQuery(event.target.value);
            setIndex(0);
          }}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing || !results.length) return;
            if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
              event.preventDefault();
              const step = event.key === 'ArrowDown' ? 1 : -1;
              setIndex((selected + step + results.length) % results.length);
            } else if (event.key === 'Enter') {
              event.preventDefault();
              const command = results[selected];
              if (command) choose(command);
            }
          }}
        />
        <ul id={listId} className={s['results']} role="listbox" aria-label="Commands">
          {results.map((command, position) => (
            <li
              id={`${listId}-${position}`}
              key={command.to ?? command.label}
              role="option"
              aria-selected={position === selected}
              onClick={() => choose(command)}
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
  const [invocation, setInvocation] = useState<{
    user: CurrentUser;
    opener: HTMLElement | null;
  } | null>(null);
  const [ips, setDashboardIps] = useState<string[]>([]);
  const open = user !== null && invocation?.user === user;
  const openPalette = useCallback(
    (trigger?: HTMLElement) => {
      if (!user) return;
      const active = trigger ?? document.activeElement;
      setInvocation({ user, opener: active instanceof HTMLElement ? active : null });
    },
    [user],
  );
  const close = () => setInvocation(null);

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

      if (event.repeat || open) return;
      const pending = chordAt !== null && Date.now() - chordAt < 1000;
      chordAt = null;
      if (event.metaKey || event.ctrlKey || event.altKey || isEditableTarget(event.target)) return;
      if (key === 'g') chordAt = Date.now();
      if (pending && (key === 'd' || key === 'a')) {
        event.preventDefault();
        void navigate(key === 'd' ? '/dashboard' : '/alerts');
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [navigate, open, openPalette, user]);

  const commands: Command[] = [
    { label: 'Dashboard', to: '/dashboard', hint: 'G D' },
    ...(isAnalyst
      ? [
          { label: 'Alerts', to: '/alerts', hint: 'G A' },
          ...ALERT_PRESETS,
          ...ips.map((ip) => ({ label: `Alerts for ${ip}`, to: alertIpPath(ip) })),
        ]
      : []),
    ...(signingOut ? [] : [{ label: 'Sign out' }]),
  ];

  return (
    <PaletteContext.Provider value={{ openPalette, setDashboardIps }}>
      {children}
      {open && (
        <PaletteDialog
          commands={commands}
          opener={invocation.opener}
          close={close}
          choose={(command) => {
            close();
            if (command.to) void navigate(command.to);
            else void logout();
          }}
        />
      )}
    </PaletteContext.Provider>
  );
}
