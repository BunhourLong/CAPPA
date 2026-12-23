import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  type RefObject,
} from 'react';
import { useLocation, useSearchParams } from 'react-router';

import {
  confidenceLevel,
  describeAttack,
  blockedLabel,
  isBlocked,
  isEnforced,
  isSuppressed,
  isTrusted,
  metadataEntries,
  observedEvidence,
  pendingReviewCount,
} from '../core/alert-insights';
import {
  cx,
  enforcementWindow,
  formatScore,
  formatUtcTimestamp,
  humanize,
  joinPresent,
} from '../core/format';
import type {
  Alert,
  AlertFilters,
  AlertStatus,
  AlertsView,
  EnforcementMode,
  IpControlAction,
} from '../core/models';
import { useSession } from '../core/session';
import { alertIpPath, isEditableTarget, paletteShortcut } from '../core/shortcuts';
import { ApiError, apiErrorMessage, siemApi } from '../core/siem-api';
import { usePoll } from '../core/use-poll';
import { AppHeader } from '../shared/AppHeader';
import { useCommandPalette, type Command } from '../shared/CommandPalette';
import { Icon } from '../shared/Icons';
import s from './AlertsPage.module.css';

const POLL_MS = 5_000;
const IP_FILTER_DEBOUNCE_MS = 600;
const CLEAR_ALL_KEY = 'all-alerts';
const WIDE_MEDIA_QUERY = '(min-width: 960px)';
const matchesNarrow = () => {
  const media = window.matchMedia?.(WIDE_MEDIA_QUERY);
  return media ? !media.matches : false;
};

const VALID_SEVERITIES = new Set(['high', 'medium', 'low']);
const VALID_STATUSES = new Set<AlertStatus>(['unresolved', 'safe', 'malicious']);

const STATUS_ACTIONS: readonly { status: AlertStatus; label: string; shortcut: string }[] = [
  { status: 'unresolved', label: 'Unresolved', shortcut: 'u' },
  { status: 'safe', label: 'Safe', shortcut: 's' },
  { status: 'malicious', label: 'Malicious', shortcut: 'm' },
];

const REPUTATION_STEPS = [
  { state: 'trusted', label: 'Trusted', color: 'var(--safe)' },
  { state: 'unknown', label: 'Unknown', color: 'var(--unknown)' },
  { state: 'suspicious', label: 'Suspicious', color: 'var(--hold)' },
  { state: 'throttled', label: 'Throttled', color: 'var(--throttle)' },
  { state: 'blocked', label: 'Blocked', color: 'var(--crit)' },
] as const;

const SEVERITY_DOT: Record<string, string> = {
  high: 'var(--crit)',
  medium: 'var(--hold)',
  low: 'var(--safe)',
};

function filtersFromQuery(params: URLSearchParams): AlertFilters {
  const rawSeverity = params.get('severity') ?? '';
  const rawStatus = params.get('status') ?? '';
  return {
    type: params.get('type') ?? '',
    severity: VALID_SEVERITIES.has(rawSeverity) ? rawSeverity : '',
    status: VALID_STATUSES.has(rawStatus as AlertStatus) ? rawStatus : '',
    ip: params.get('ip') ?? '',
    blockedOnly: params.get('blocked_only') === 'true',
  };
}

function filtersToQuery(filters: AlertFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.type) params.set('type', filters.type);
  if (filters.severity) params.set('severity', filters.severity);
  if (filters.status) params.set('status', filters.status);
  if (filters.ip) params.set('ip', filters.ip);
  if (filters.blockedOnly) params.set('blocked_only', 'true');
  return params;
}

function toRow(alert: Alert, mode: EnforcementMode) {
  const decision = isBlocked(alert);
  const blocked = decision && isEnforced(alert, mode);
  const rawState = decision
    ? 'blocked'
    : alert.current_state || alert.reputation_status || 'unknown';
  const step = REPUTATION_STEPS.find((entry) => entry.state === rawState) ?? REPUTATION_STEPS[1];
  const stateStep = decision ? { ...step, label: blockedLabel(alert, mode) } : step;
  return {
    alert,
    stateStep,
    confidence: confidenceLevel(alert.confidence),
    description: describeAttack(alert.type),
    evidence: observedEvidence(alert.metadata),
    metadata: metadataEntries(alert.metadata),
    location: joinPresent([alert.city, alert.subdivision, alert.country]),
    nonPublicScope: alert.ip_scope && alert.ip_scope !== 'public' ? alert.ip_scope : null,
    enforcement:
      stateStep.label.toLowerCase() +
      (alert.blocked_reason ? ` (${humanize(alert.blocked_reason)})` : ''),
    enforcementWindow:
      enforcementWindow(alert, blocked ? 'blocked ' : 'would block ') ?? 'no active timer',
    analystControls: alert.whitelist ? 'whitelisted' : alert.analyst_override || 'none',
    blocked,
    trusted: isTrusted(alert),
    suppressed: isSuppressed(alert),
    pendingReview: pendingReviewCount(alert),
  };
}

type Row = ReturnType<typeof toRow>;

type PendingConfirm = {
  scope: 'all' | 'ip';
  busyKey: string;
  stateKey: string | null;
  prompt: string;
  tone: 'danger' | 'warning' | 'default';
  trigger: HTMLElement | null;
  execute: () => Promise<unknown>;
};

function DotLabel({ color, children }: { color: string; children: string }) {
  return (
    <span className={s['dot-label']}>
      <span aria-hidden="true" className={s['dot']} style={{ background: color }} />
      {children}
    </span>
  );
}

function InlineConfirmBar({
  confirm,
  busy,
  cancelRef,
  onCancel,
  onConfirm,
}: {
  confirm: PendingConfirm;
  busy: boolean;
  cancelRef: RefObject<HTMLButtonElement | null>;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const promptId = useId();
  const confirmToneClass =
    confirm.tone === 'danger'
      ? 'btn--danger'
      : confirm.tone === 'warning'
        ? 'btn--warning'
        : 'btn--primary';

  return (
    <div
      className={cx(s['confirm'], s[`confirm--${confirm.tone}`])}
      role="group"
      aria-label="Confirm action"
      aria-describedby={promptId}
    >
      <p id={promptId} className={s['confirm__prompt']}>
        {confirm.prompt}
      </p>
      <div className={s['confirm__actions']}>
        <button
          ref={cancelRef}
          type="button"
          className="btn btn--sm"
          aria-describedby={promptId}
          onClick={onCancel}
        >
          Cancel
        </button>
        <button
          type="button"
          className={cx('btn btn--sm', confirmToneClass, busy && 'btn--busy')}
          disabled={busy}
          aria-describedby={promptId}
          onClick={onConfirm}
        >
          Confirm
        </button>
      </div>
    </div>
  );
}

export default function AlertsPage() {
  const session = useSession();
  const {
    isOpen: isPaletteOpen,
    setAlertCommands,
    shortcutsEnabled,
    setShortcutsEnabled,
    setChordsSuspended,
  } = useCommandPalette();
  const [params, setParams] = useSearchParams();
  const { key } = useLocation();
  const holdNoteId = useId();
  const query = params.toString();
  // The URL is the source of truth for applied filters, so a filtered view is shareable.
  const filters = useMemo(() => filtersFromQuery(new URLSearchParams(query)), [query]);
  const activeFilterKey = useMemo(() => filtersToQuery(filters).toString(), [filters]);
  const [filterState, setFilterState] = useState({ key: activeFilterKey, epoch: 0 });
  const [ipDraft, setIpDraft] = useState(filters.ip);
  const [view, setView] = useState<AlertsView | null>(null);
  const [loadedEpoch, setLoadedEpoch] = useState<number | null>(null);
  const [failedEpoch, setFailedEpoch] = useState<number | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [mobileView, setMobileView] = useState<'queue' | 'sheet'>('queue');
  const [isNarrow, setIsNarrow] = useState(matchesNarrow);
  const filterEpoch =
    filterState.key === activeFilterKey ? filterState.epoch : filterState.epoch + 1;
  if (filterState.key !== activeFilterKey) {
    setFilterState({ key: activeFilterKey, epoch: filterEpoch });
    setMobileView('queue');
  }
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm | null>(null);
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set());
  // Synchronous twin of `busy`: two clicks before the next render must not both start.
  const busyRef = useRef(new Set<string>());
  const pendingConfirmRef = useRef<PendingConfirm | null>(null);
  useEffect(() => {
    pendingConfirmRef.current = pendingConfirm;
  });

  const mainRef = useRef<HTMLElement>(null);
  const ipInputRef = useRef<HTMLInputElement>(null);
  const queueRef = useRef<HTMLDivElement>(null);
  const sheetRef = useRef<HTMLElement>(null);
  const backBtnRef = useRef<HTMLButtonElement>(null);
  const cancelConfirmRef = useRef<HTMLButtonElement>(null);
  const mobileFocusRef = useRef<'sheet' | 'queue' | null>(null);
  const focusZoneRef = useRef<{ zone: 'back' | 'sheet' | 'queue'; alertId: number | null } | null>(
    null,
  );
  const selectedAlertIdRef = useRef<number | null>(null);
  const prevIsNarrowRef = useRef(isNarrow);
  const rowRefs = useRef(new Map<number, HTMLButtonElement>());
  // The control an action started from, watched until its refresh shows whether it survived.
  const actionFocusRef = useRef<{ node: Element; reloaded: boolean } | null>(null);
  const [actionRefreshTick, setActionRefreshTick] = useState(0);

  useEffect(() => {
    document.title = 'Cappa Alerts';
  }, []);

  useEffect(() => {
    const media = window.matchMedia?.(WIDE_MEDIA_QUERY);
    const syncNarrow = (event?: Event) => {
      setIsNarrow(
        event && 'matches' in event && typeof event.matches === 'boolean'
          ? !event.matches
          : matchesNarrow(),
      );
    };
    syncNarrow();
    media?.addEventListener?.('change', syncNarrow);
    window.addEventListener('resize', syncNarrow);
    return () => {
      media?.removeEventListener?.('change', syncNarrow);
      window.removeEventListener('resize', syncNarrow);
    };
  }, []);

  /** Writes the form (with `patch`) to the URL, replacing history like a filter tweak should. */
  function applyFilters(patch: Partial<AlertFilters>): void {
    const next = filtersToQuery({ ...filters, ip: ipDraft.trim(), ...patch });
    if (next.toString() !== query) setParams(next, { replace: true });
  }
  const applyLatest = useRef(applyFilters);
  useEffect(() => {
    applyLatest.current = applyFilters;
  });

  // Back/forward navigation changes the URL under the IP box; show what is applied.
  // Keyed on the history entry: a move between entries with the same IP still drops the draft.
  useEffect(() => {
    setIpDraft((draft) => (draft.trim() === filters.ip ? draft : filters.ip));
  }, [key, filters.ip]);

  // Preset chips and Type apply at once; the IP box waits for typing to pause.
  useEffect(() => {
    if (ipDraft.trim() === filters.ip) return;
    const timer = setTimeout(() => applyLatest.current({}), IP_FILTER_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [ipDraft, filters.ip]);

  const loadAlerts = useCallback(
    (signal: AbortSignal) =>
      siemApi.alerts(filters, signal).then((next) => ({ view: next, epoch: filterEpoch })),
    [filters, filterEpoch],
  );

  const reload = usePoll(loadAlerts, POLL_MS, (next) => {
    setFailedEpoch(next ? null : filterEpoch);
    if (!next) {
      if (actionFocusRef.current?.reloaded) actionFocusRef.current = null;
      return;
    }
    // An unchanged view must still settle the watch.
    if (actionFocusRef.current?.reloaded) setActionRefreshTick((tick) => tick + 1);
    setView(next.view);
    setLoadedEpoch(next.epoch);
    if (next.view.alerts.length === 0) setMobileView('queue');
    setSelectedId((prev) =>
      prev !== null && next.view.alerts.some((a) => a.id === prev)
        ? prev
        : (next.view.alerts[0]?.id ?? null),
    );
  });

  const loadFailed = failedEpoch === filterEpoch;
  const currentView = loadedEpoch === filterEpoch ? view : null;
  const rows = useMemo(
    () => currentView?.alerts.map((item) => toRow(item, currentView.enforcement_mode)) ?? [],
    [currentView],
  );
  const selectedRow = useMemo(
    () => rows.find((row) => row.alert.id === selectedId) ?? rows[0] ?? null,
    [rows, selectedId],
  );
  const selectedAlertId = selectedRow?.alert.id ?? null;
  const selectedEnforcementKey = selectedRow
    ? JSON.stringify([
        selectedRow.alert.id,
        selectedRow.alert.ip,
        selectedRow.alert.current_state ?? '',
        selectedRow.alert.reputation_status ?? '',
        selectedRow.alert.manual_blocked,
        selectedRow.alert.blocked_reason ?? '',
        selectedRow.alert.alert_hold_active,
        selectedRow.alert.whitelist,
        selectedRow.alert.analyst_override ?? '',
        selectedRow.blocked,
        selectedRow.trusted,
        selectedRow.suppressed,
      ])
    : null;
  const activeMobileView = selectedRow ? mobileView : 'queue';
  const isFiltered = filtersToQuery(filters).size > 0;

  /** Known types, plus the active filter so a URL-provided type stays selected. */
  const types = view?.alert_types ?? [];
  const alertTypes =
    filters.type && !types.includes(filters.type) ? [...types, filters.type] : types;

  // Register loaded alerts and distinct offending IPs in CommandPalette; clear on unmount.
  useEffect(() => {
    const alerts = currentView?.alerts ?? [];
    const seenIps = new Set<string>();
    const commands: Command[] = [];
    for (const item of alerts) {
      commands.push({
        id: `alert:${item.id}`,
        label: `#${item.id} ${humanize(item.type)} — ${item.ip}`,
        hint: item.severity,
        onSelect: () => {
          mobileFocusRef.current = matchesNarrow() ? 'sheet' : 'queue';
          setSelectedId(item.id);
          setMobileView('sheet');
          rowRefs.current.get(item.id)?.scrollIntoView?.({ block: 'nearest' });
        },
      });
      if (!seenIps.has(item.ip)) {
        seenIps.add(item.ip);
        commands.push({
          id: `alert-ip:${item.ip}`,
          label: `Alerts for ${item.ip}`,
          to: alertIpPath(item.ip),
        });
      }
    }
    setAlertCommands(commands);
  }, [currentView, setAlertCommands]);

  useEffect(() => () => setAlertCommands([]), [setAlertCommands]);

  // Focus Cancel as safe default whenever an inline confirmation opens.
  useEffect(() => {
    if (pendingConfirm) cancelConfirmRef.current?.focus();
  }, [pendingConfirm]);

  // A G D / G A chord would navigate away and silently discard the confirmation.
  useEffect(() => {
    setChordsSuspended(pendingConfirm !== null);
    return () => setChordsSuspended(false);
  }, [pendingConfirm, setChordsSuspended]);

  const cancelConfirm = useCallback((restoreFocus = true) => {
    const current = pendingConfirmRef.current;
    pendingConfirmRef.current = null;
    setPendingConfirm(null);
    if (restoreFocus && current) {
      (current.trigger?.isConnected ? current.trigger : mainRef.current)?.focus();
    }
  }, []);

  useEffect(() => {
    selectedAlertIdRef.current = selectedAlertId;
  }, [selectedAlertId]);

  const confirmHasFocus = () =>
    !!cancelConfirmRef.current?.closest('[role="group"]')?.contains(document.activeElement);

  // Auto-cancel when the selected alert changes, or for IP actions its enforcement state.
  useEffect(() => {
    const current = pendingConfirmRef.current;
    if (!current) return;
    const nextKey = current.scope === 'ip' ? selectedEnforcementKey : String(selectedAlertId);
    if (current.stateKey === nextKey) return;
    const active = document.activeElement;
    const lostToBody = !active || active === document.body || active === document.documentElement;
    cancelConfirm(confirmHasFocus() || lostToBody);
  }, [selectedAlertId, selectedEnforcementKey, cancelConfirm]);

  // Auto-cancel IP confirmation when narrow layout hides the detail sheet in queue view.
  useEffect(() => {
    if (!isNarrow || activeMobileView !== 'queue') return;
    if (pendingConfirmRef.current?.scope !== 'ip') return;
    const inConfirm = confirmHasFocus();
    cancelConfirm(false);
    if (inConfirm) {
      (rowRefs.current.get(selectedAlertIdRef.current ?? -1) ?? mainRef.current)?.focus();
    }
  }, [isNarrow, activeMobileView, cancelConfirm]);

  // Auto-cancel any confirmation if admin privileges change.
  useEffect(() => {
    cancelConfirm(confirmHasFocus());
  }, [session.isAdmin, cancelConfirm]);

  // Track last focused queue/sheet zone so 960px CSS hide-blurs to body can still rescue focus.
  useEffect(() => {
    const onFocus = (event: FocusEvent) => {
      const target = event.target;
      if (
        !(target instanceof Element) ||
        target === document.body ||
        target === document.documentElement ||
        target.closest('dialog')
      ) {
        return;
      }
      if (target !== actionFocusRef.current?.node) actionFocusRef.current = null;
      if (target === backBtnRef.current) {
        focusZoneRef.current = { zone: 'back', alertId: selectedAlertIdRef.current };
      } else if (sheetRef.current?.contains(target)) {
        focusZoneRef.current = { zone: 'sheet', alertId: selectedAlertIdRef.current };
      } else if (queueRef.current?.contains(target)) {
        let alertId = selectedAlertIdRef.current;
        for (const [id, node] of rowRefs.current) {
          if (node === target || node.contains(target)) {
            alertId = id;
            break;
          }
        }
        focusZoneRef.current = { zone: 'queue', alertId };
      } else {
        focusZoneRef.current = null;
      }
    };
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target;
      if (target instanceof Element && target.closest('dialog')) return;
      if (
        !(target instanceof Node) ||
        (!sheetRef.current?.contains(target) && !queueRef.current?.contains(target))
      ) {
        focusZoneRef.current = null;
        actionFocusRef.current = null;
      }
    };
    document.addEventListener('focus', onFocus, true);
    document.addEventListener('pointerdown', onPointerDown);
    return () => {
      document.removeEventListener('focus', onFocus, true);
      document.removeEventListener('pointerdown', onPointerDown);
    };
  }, []);

  // Move focus across mobile queue/sheet transitions (and palette selection), or rescue hidden controls across 960px.
  useEffect(() => {
    const crossedBreakpoint = prevIsNarrowRef.current !== isNarrow;
    // Leave the previous width untouched while the palette is open, so its close still sees the crossing.
    if (isPaletteOpen) return;
    prevIsNarrowRef.current = isNarrow;
    const target = mobileFocusRef.current;
    if (target) {
      mobileFocusRef.current = null;
      if (target === 'sheet' && activeMobileView === 'sheet') {
        (backBtnRef.current ?? sheetRef.current)?.focus();
      } else if (
        target === 'queue' &&
        (!isNarrow || activeMobileView === 'queue') &&
        selectedAlertId !== null
      ) {
        rowRefs.current.get(selectedAlertId)?.focus();
      }
      return;
    }
    const active = document.activeElement;
    const lostToBody = !active || active === document.body || active === document.documentElement;
    const last = focusZoneRef.current;
    // Any mounted queue row can lose focus to a hide; back/sheet must still match the selection.
    const stillValid =
      last?.zone === 'queue'
        ? last.alertId !== null && rowRefs.current.has(last.alertId)
        : last?.alertId === selectedAlertId;
    const rescued = crossedBreakpoint && lostToBody && stillValid ? last?.zone : null;
    if (!isNarrow) {
      if ((active === backBtnRef.current || rescued === 'back') && selectedAlertId !== null) {
        rowRefs.current.get(selectedAlertId)?.focus();
      }
    } else if (activeMobileView === 'queue') {
      if (
        (sheetRef.current?.contains(active) || rescued === 'sheet' || rescued === 'back') &&
        selectedAlertId !== null
      ) {
        rowRefs.current.get(selectedAlertId)?.focus();
      }
    } else if (queueRef.current?.contains(active) || rescued === 'queue') {
      (backBtnRef.current ?? sheetRef.current)?.focus();
    }
  }, [activeMobileView, selectedAlertId, isPaletteOpen, isNarrow]);

  // A refresh after an action can unmount the focused row or Back button, dropping focus to body.
  useEffect(() => {
    const pending = actionFocusRef.current;
    // The open palette holds focus; settle once it has closed.
    if (isPaletteOpen || !pending) return;
    if (!pending.node.isConnected) {
      actionFocusRef.current = null;
      const active = document.activeElement;
      if (!active || active === document.body || active === document.documentElement) {
        mainRef.current?.focus();
      }
    } else if (pending.reloaded) {
      actionFocusRef.current = null;
    }
  }, [view, actionRefreshTick, isPaletteOpen]);

  /** Buttons sharing a busy key are disabled while it runs, so an action cannot start twice. */
  async function run(busyKey: string, action: () => Promise<unknown>): Promise<void> {
    if (busyRef.current.has(busyKey)) return;
    // The clicked button goes disabled, and a filtered refresh may unmount its sheet.
    const active = document.activeElement;
    // Only this call's watch: an earlier action must not settle a newer one's.
    let watched: { node: Element; reloaded: boolean } | null = null;
    if (
      active instanceof HTMLButtonElement &&
      active !== backBtnRef.current &&
      sheetRef.current?.contains(active)
    ) {
      mainRef.current?.focus();
    } else if (
      active &&
      (queueRef.current?.contains(active) || sheetRef.current?.contains(active))
    ) {
      watched = { node: active, reloaded: false };
      actionFocusRef.current = watched;
    }
    const refresh = () => {
      if (watched && actionFocusRef.current === watched) watched.reloaded = true;
      reload();
    };
    busyRef.current.add(busyKey);
    setBusy(new Set(busyRef.current));
    setActionError(null);
    try {
      await action();
      refresh();
    } catch (error) {
      // 401/403 are handled globally by the API client's auth redirects.
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
        if (watched && actionFocusRef.current === watched) actionFocusRef.current = null;
      } else {
        setActionError(apiErrorMessage(error));
        refresh();
      }
    } finally {
      busyRef.current.delete(busyKey);
      setBusy(new Set(busyRef.current));
    }
  }

  const setStatus = (alert: Alert, status: AlertStatus) =>
    void run(`alert:${alert.id}`, () => siemApi.setAlertStatus(alert.id, status));

  const releaseIp = (alert: Alert) => void run(`ip:${alert.ip}`, () => siemApi.releaseIp(alert.ip));

  function executeConfirm(): void {
    const current = pendingConfirmRef.current;
    if (!current) return;
    pendingConfirmRef.current = null;
    setPendingConfirm(null);
    // The confirm bar unmounts and a refresh may drop the whole sheet, so park focus on main.
    mainRef.current?.focus();
    if (
      current.scope === 'ip' &&
      (current.stateKey !== selectedEnforcementKey || (isNarrow && activeMobileView === 'queue'))
    ) {
      return;
    }
    void run(current.busyKey, current.execute);
  }

  function clearFilters(focusMain = false): void {
    // Clear/Reset filters unmount themselves; the All chip stays.
    if (focusMain) mainRef.current?.focus();
    setIpDraft('');
    setParams(new URLSearchParams(), { replace: true });
  }

  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    applyFilters({});
  }

  function onIpKeyDown(event: ReactKeyboardEvent<HTMLInputElement>): void {
    if (event.key === 'Escape' && !event.nativeEvent.isComposing) {
      event.preventDefault();
      if (pendingConfirmRef.current) {
        cancelConfirm(true);
        return;
      }
      if (ipDraft) {
        setIpDraft('');
        applyFilters({ ip: '' });
      } else {
        event.currentTarget.blur();
      }
    }
  }

  // Single stable window keydown listener via ref checking fresh state.
  const keyHandlerRef = useRef<(event: KeyboardEvent) => void>(() => {});
  useEffect(() => {
    keyHandlerRef.current = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || isPaletteOpen) return;
      if (event.metaKey || event.ctrlKey || event.altKey) return;

      if (pendingConfirm) {
        if (event.key === 'Escape') {
          event.preventDefault();
          cancelConfirm(true);
        }
        return;
      }

      if (isEditableTarget(event.target)) return;

      const moveBy = (delta: number, focusRow: boolean, fromFocused = false) => {
        let currentIndex = fromFocused
          ? rows.findIndex((row) =>
              rowRefs.current.get(row.alert.id)?.contains(document.activeElement),
            )
          : -1;
        if (currentIndex < 0 && selectedRow) {
          currentIndex = rows.findIndex((row) => row.alert.id === selectedRow.alert.id);
        }
        const nextIndex =
          currentIndex < 0 ? 0 : Math.max(0, Math.min(rows.length - 1, currentIndex + delta));
        const nextId = rows[nextIndex]?.alert.id;
        if (nextId === undefined) return;
        if (nextId !== selectedRow?.alert.id && isNarrow && activeMobileView === 'sheet') {
          mobileFocusRef.current = 'sheet';
        }
        setSelectedId(nextId);
        const button = rowRefs.current.get(nextId);
        if (focusRow) button?.focus();
        button?.scrollIntoView?.({ block: 'nearest' });
      };

      if (
        rows.length > 0 &&
        (event.key === 'ArrowDown' || event.key === 'ArrowUp') &&
        queueRef.current?.contains(document.activeElement)
      ) {
        event.preventDefault();
        moveBy(event.key === 'ArrowDown' ? 1 : -1, true, true);
        return;
      }

      const isOutsideMain = (node: EventTarget | null) =>
        node instanceof Element &&
        node !== document.body &&
        node !== document.documentElement &&
        !mainRef.current?.contains(node);

      if (
        !shortcutsEnabled ||
        isOutsideMain(event.target) ||
        isOutsideMain(document.activeElement)
      ) {
        return;
      }

      const lower = event.key.toLowerCase();
      if (event.key === '/') {
        event.preventDefault();
        ipInputRef.current?.focus();
        ipInputRef.current?.select();
        return;
      }

      if (!rows.length) return;

      if (lower === 'j') {
        event.preventDefault();
        moveBy(1, !isNarrow || activeMobileView === 'queue');
        return;
      }
      if (lower === 'k') {
        event.preventDefault();
        moveBy(-1, !isNarrow || activeMobileView === 'queue');
        return;
      }

      const selectedRowButton = selectedRow
        ? (rowRefs.current.get(selectedRow.alert.id) ?? null)
        : null;
      const isOnSelectedAlert = (node: EventTarget | null) =>
        node instanceof Element &&
        (node === selectedRowButton || !!sheetRef.current?.contains(node));

      if (
        event.repeat ||
        !selectedRow ||
        loadedEpoch !== filterEpoch ||
        !isOnSelectedAlert(event.target) ||
        !isOnSelectedAlert(document.activeElement)
      ) {
        return;
      }
      if (lower === 'u' || lower === 's' || lower === 'm') {
        const targetStatus: AlertStatus =
          lower === 'u' ? 'unresolved' : lower === 's' ? 'safe' : 'malicious';
        if (selectedRow.alert.status !== targetStatus) {
          event.preventDefault();
          setStatus(selectedRow.alert, targetStatus);
        }
      }
    };
  });

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => keyHandlerRef.current(event);
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const clearBusy = busy.has(CLEAR_ALL_KEY);
  const selectedAlert = selectedRow?.alert ?? null;
  const selectedAlertBusy = selectedAlert ? busy.has(`alert:${selectedAlert.id}`) : false;
  const selectedIpBusy = selectedAlert ? busy.has(`ip:${selectedAlert.ip}`) : false;

  /** A protected-range 409 becomes a second inline confirmation that sends the override. */
  async function blockOrConfirmOverride(target: Alert, trigger: HTMLElement): Promise<unknown> {
    try {
      return await siemApi.blockIp(target.ip, target.endpoint);
    } catch (error) {
      if (!(
        error instanceof ApiError &&
        error.status === 409 &&
        error.detail === 'protected_range'
      )) {
        throw error;
      }
      setPendingConfirm({
        scope: 'ip',
        busyKey: `ip:${target.ip}`,
        stateKey: selectedEnforcementKey,
        prompt: `${target.ip} is in a protected range (loopback, proxy or operator network). Block it anyway?`,
        tone: 'danger',
        trigger,
        execute: () => siemApi.blockIp(target.ip, target.endpoint, undefined, true),
      });
      return undefined;
    }
  }

  function requestIpControl(
    targetAlert: Alert,
    action: IpControlAction,
    prompt: string,
    tone: PendingConfirm['tone'],
    trigger: HTMLElement,
  ): void {
    setPendingConfirm({
      scope: 'ip',
      busyKey: `ip:${targetAlert.ip}`,
      stateKey: selectedEnforcementKey,
      prompt,
      tone,
      trigger,
      execute: () => siemApi.ipControl(targetAlert.ip, action),
    });
  }

  return (
    <>
      <AppHeader subtitle="Alert operations" />

      <main ref={mainRef} tabIndex={-1} className={cx('container', s['alerts'])}>
        <section className={s['ledger']}>
          <div className={s['ledger__header']}>
            <div className={s['ledger__title-group']}>
              <h2 className={s['ledger__title']}>Alerts</h2>
              <p className={s['ledger__live']}>
                {view?.blocked_ip_count ?? 0}{' '}
                {view?.enforcement_mode === 'observe'
                  ? 'block decisions (observe mode)'
                  : 'blocked IPs'}{' '}
                — live, refreshes every 5s
              </p>
            </div>
            {session.isAdmin && (
              <button
                type="button"
                className={cx('btn btn--sm btn--danger', clearBusy && 'btn--busy')}
                disabled={clearBusy}
                onClick={(event) =>
                  setPendingConfirm({
                    scope: 'all',
                    busyKey: CLEAR_ALL_KEY,
                    stateKey: String(selectedAlertId),
                    prompt:
                      'Archive all alerts? They leave every list and stop counting toward blocks.',
                    tone: 'danger',
                    trigger: event.currentTarget,
                    execute: siemApi.clearAlerts,
                  })
                }
              >
                Clear all alerts
              </button>
            )}
          </div>

          {pendingConfirm?.scope === 'all' && (
            <div className={s['ledger__confirm']}>
              <InlineConfirmBar
                confirm={pendingConfirm}
                busy={clearBusy}
                cancelRef={cancelConfirmRef}
                onCancel={() => cancelConfirm(true)}
                onConfirm={executeConfirm}
              />
            </div>
          )}

          {actionError && (
            <div className={cx('notice', s['alerts__error'])} role="alert">
              <span>{actionError}</span>
              <button
                type="button"
                className={s['alerts__dismiss']}
                aria-label="Dismiss"
                onClick={() => {
                  setActionError(null);
                  mainRef.current?.focus();
                }}
              >
                ×
              </button>
            </div>
          )}

          <form className={s['filters']} onSubmit={submit} role="search" aria-label="Filter alerts">
            <div className={s['chips']} role="group" aria-label="Quick filters">
              <button
                type="button"
                className={cx('btn btn--sm', s['chip'])}
                aria-pressed={!isFiltered}
                onClick={() => clearFilters()}
              >
                All
              </button>
              <button
                type="button"
                className={cx('btn btn--sm', s['chip'])}
                aria-pressed={filters.status === 'unresolved'}
                onClick={() =>
                  applyFilters({ status: filters.status === 'unresolved' ? '' : 'unresolved' })
                }
              >
                Needs review
              </button>
              <button
                type="button"
                className={cx('btn btn--sm', s['chip'])}
                aria-pressed={filters.severity === 'high'}
                onClick={() =>
                  applyFilters({ severity: filters.severity === 'high' ? '' : 'high' })
                }
              >
                High severity
              </button>
              <button
                type="button"
                className={cx('btn btn--sm', s['chip'])}
                aria-pressed={filters.status === 'malicious'}
                onClick={() =>
                  applyFilters({ status: filters.status === 'malicious' ? '' : 'malicious' })
                }
              >
                Malicious
              </button>
              <button
                type="button"
                className={cx('btn btn--sm', s['chip'])}
                aria-pressed={filters.blockedOnly}
                onClick={() => applyFilters({ blockedOnly: !filters.blockedOnly })}
              >
                {view?.enforcement_mode === 'observe' ? 'Block decisions only' : 'Blocked only'}
              </button>
            </div>

            <div className={s['filters__controls']}>
              <div className={s['filters__field']}>
                <label className="field__label" htmlFor="filter-type">
                  Type
                </label>
                <select
                  id="filter-type"
                  className="control"
                  value={filters.type}
                  onChange={(event) => applyFilters({ type: event.target.value })}
                >
                  <option value="">All types</option>
                  {alertTypes.map((type) => (
                    <option key={type} value={type}>
                      {humanize(type)}
                    </option>
                  ))}
                </select>
              </div>

              <div className={s['filters__field']}>
                <label className="field__label" htmlFor="filter-ip">
                  IP
                </label>
                <input
                  ref={ipInputRef}
                  id="filter-ip"
                  type="text"
                  className={cx('control', s['filters__ip'])}
                  placeholder="Filter by IP…"
                  autoComplete="off"
                  spellCheck={false}
                  value={ipDraft}
                  onChange={(event) => setIpDraft(event.target.value)}
                  onKeyDown={onIpKeyDown}
                />
              </div>

              {isFiltered && (
                <button
                  type="button"
                  className={cx('btn btn--sm', s['filters__clear'])}
                  onClick={() => clearFilters(true)}
                >
                  Clear filters
                </button>
              )}

              <p className={s['filters__count']} aria-live="polite">
                {rows.length} result(s){' '}
                {isFiltered && <span className={s['filters__filtered']}>— filtered</span>}
              </p>
            </div>
          </form>

          <div className={s['workspace']} data-mobile-view={activeMobileView}>
            <div className={s['queue']} ref={queueRef}>
              {rows.length > 0 ? (
                <ul className={s['queue__list']} aria-label="Alert queue">
                  {rows.map((row) => {
                    const { alert } = row;
                    const isSelected = alert.id === selectedAlertId;
                    return (
                      <li key={alert.id} className={s['queue__item']}>
                        <button
                          ref={(node) => {
                            if (node) rowRefs.current.set(alert.id, node);
                            else rowRefs.current.delete(alert.id);
                          }}
                          type="button"
                          className={cx(s['queue__row'], isSelected && s['queue__row--selected'])}
                          aria-current={isSelected ? 'true' : undefined}
                          onClick={() => {
                            setSelectedId(alert.id);
                            if (matchesNarrow()) {
                              if (activeMobileView === 'sheet' && alert.id === selectedAlertId) {
                                (backBtnRef.current ?? sheetRef.current)?.focus();
                              } else {
                                mobileFocusRef.current = 'sheet';
                              }
                            }
                            setMobileView('sheet');
                          }}
                        >
                          <div className={s['queue__top']}>
                            <span className={s['queue__id']}>#{alert.id}</span>
                            <DotLabel color={SEVERITY_DOT[alert.severity] ?? 'var(--unknown)'}>
                              {alert.severity}
                            </DotLabel>
                            <span className={s['queue__time']}>
                              {formatUtcTimestamp(alert.created_at)}
                            </span>
                          </div>
                          <div className={s['queue__target']}>
                            <span className="mono">{alert.ip}</span>
                            {row.blocked && (
                              <span className={s['queue__lock']}>
                                <Icon name="lock" />
                              </span>
                            )}
                            <DotLabel color={row.stateStep.color}>{row.stateStep.label}</DotLabel>
                          </div>
                          <div className={s['queue__attack']}>
                            <span className={s['queue__type']}>{humanize(alert.type)}</span>
                            <span className={cx('mono', s['queue__endpoint'])}>
                              {alert.endpoint}
                            </span>
                          </div>
                          <p className={s['queue__message']}>{alert.message}</p>
                          <div className={s['queue__meta']}>
                            <span className={s['tag']}>{alert.status}</span>
                            {alert.alert_hold_active && <span className={s['tag']}>Hold</span>}
                            <span>{formatScore(alert.current_score)}</span>
                            <span>{alert.confidence}%</span>
                          </div>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <div className={s['empty']}>
                  <p>
                    {currentView
                      ? 'No alerts found.'
                      : loadFailed
                        ? 'Alerts are unavailable. Retrying every 5 seconds…'
                        : 'Loading alerts…'}
                  </p>
                  {currentView && isFiltered && (
                    <button
                      type="button"
                      className="btn btn--sm"
                      onClick={() => clearFilters(true)}
                    >
                      Reset filters
                    </button>
                  )}
                </div>
              )}
            </div>

            {selectedRow && selectedAlert && (
              <section
                key={selectedAlert.id}
                ref={sheetRef}
                tabIndex={-1}
                className={s['sheet']}
                aria-label="Alert details"
              >
                <header className={s['sheet__header']}>
                  <div className={s['sheet__header-top']}>
                    <button
                      ref={backBtnRef}
                      type="button"
                      className={cx('btn btn--sm', s['sheet__back'])}
                      onClick={() => {
                        if (pendingConfirmRef.current?.scope === 'ip') {
                          cancelConfirm(false);
                        }
                        if (activeMobileView === 'queue') {
                          if (selectedAlertId !== null) {
                            rowRefs.current.get(selectedAlertId)?.focus();
                          }
                          return;
                        }
                        mobileFocusRef.current = 'queue';
                        setMobileView('queue');
                      }}
                    >
                      Back to queue
                    </button>
                    <span className={s['sheet__id']}>#{selectedAlert.id}</span>
                    <span className={s['sheet__time']}>
                      {formatUtcTimestamp(selectedAlert.created_at)}
                    </span>
                    <DotLabel color={SEVERITY_DOT[selectedAlert.severity] ?? 'var(--unknown)'}>
                      {selectedAlert.severity}
                    </DotLabel>
                    <span className={s['sheet__confidence']}>
                      {selectedAlert.confidence}% — {selectedRow.confidence}
                    </span>
                  </div>

                  <h3 className={s['sheet__title']}>{humanize(selectedAlert.type)}</h3>
                  <p className={s['sheet__target']}>
                    <span className="mono">{selectedAlert.ip}</span>
                    <span aria-hidden="true">·</span>
                    <span className="mono">{selectedAlert.endpoint}</span>
                  </p>
                  <p className={s['sheet__description']}>{selectedRow.description}</p>
                  <p className={s['sheet__message']}>{selectedAlert.message}</p>
                </header>

                <div className={s['sheet__section']}>
                  <p className={s['section-label']}>Verdict</p>
                  <div className={s['verdict-group']} role="group" aria-label="Alert status">
                    {STATUS_ACTIONS.map((action) => {
                      const current = selectedAlert.status === action.status;
                      return (
                        <button
                          key={action.status}
                          type="button"
                          className={cx(
                            'btn btn--sm',
                            s['verdict-btn'],
                            selectedAlertBusy && 'btn--busy',
                          )}
                          aria-pressed={current}
                          aria-keyshortcuts={shortcutsEnabled ? action.shortcut : undefined}
                          disabled={current || selectedAlertBusy}
                          onClick={() => setStatus(selectedAlert, action.status)}
                        >
                          {action.label}
                          <kbd aria-hidden="true" className={s['kbd']}>
                            {action.shortcut.toUpperCase()}
                          </kbd>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {selectedRow.evidence && (
                  <div className={s['sheet__section']}>
                    <p className={s['section-label']}>Observed payload / evidence</p>
                    <pre className={s['sheet__evidence']}>{selectedRow.evidence}</pre>
                  </div>
                )}

                {selectedRow.metadata.length > 0 && (
                  <div className={s['sheet__section']}>
                    <p className={s['section-label']}>Detection metadata</p>
                    <dl className={s['metadata-grid']}>
                      {selectedRow.metadata.map((entry) => (
                        <div key={entry.key} className={s['metadata-grid__item']}>
                          <dt>{entry.key}</dt>
                          <dd title={entry.value}>{entry.value}</dd>
                        </div>
                      ))}
                    </dl>
                  </div>
                )}

                <div className={s['sheet__section']}>
                  <p className={s['section-label']}>Reputation state</p>
                  <ol className={s['stepper']} aria-label="Reputation state">
                    {REPUTATION_STEPS.map((step) => {
                      const active = step.state === selectedRow.stateStep.state;
                      return (
                        <li
                          key={step.state}
                          className={cx(s['stepper__step'], active && s['stepper__step--active'])}
                          aria-current={active ? 'step' : undefined}
                        >
                          <DotLabel color={step.color}>
                            {active ? selectedRow.stateStep.label : step.label}
                          </DotLabel>
                        </li>
                      );
                    })}
                  </ol>

                  <dl className={s['details-grid']}>
                    <div>
                      <dt>Current score</dt>
                      <dd>{formatScore(selectedAlert.current_score)}</dd>
                    </div>
                    <div>
                      <dt>Block count / streak</dt>
                      <dd>
                        {selectedAlert.block_count} blocks, {selectedAlert.offense_streak} streak
                      </dd>
                    </div>
                    <div>
                      <dt>IP enforcement</dt>
                      <dd>{selectedRow.enforcement}</dd>
                    </div>
                    <div>
                      <dt>Enforcement windows</dt>
                      <dd>{selectedRow.enforcementWindow}</dd>
                    </div>
                    <div>
                      <dt>Analyst controls</dt>
                      <dd>{selectedRow.analystControls}</dd>
                    </div>
                    <div>
                      <dt>Approximate location</dt>
                      <dd className={cx(!selectedRow.location && s['muted'])}>
                        {selectedRow.location ||
                          (selectedRow.nonPublicScope
                            ? `Unavailable for ${selectedRow.nonPublicScope} IPs`
                            : 'Unavailable')}
                      </dd>
                    </div>
                    <div>
                      <dt>GeoIP accuracy</dt>
                      <dd className={cx(!selectedAlert.accuracy_radius_km && s['muted'])}>
                        {selectedAlert.accuracy_radius_km
                          ? `${selectedAlert.accuracy_radius_km} km radius`
                          : selectedRow.nonPublicScope
                            ? `Skipped for ${selectedRow.nonPublicScope} IP`
                            : 'Unknown'}
                      </dd>
                    </div>
                  </dl>
                </div>

                <div className={s['sheet__section']}>
                  <p className={s['section-label']}>Reputation reasons</p>
                  {selectedAlert.reputation_reasons.length > 0 ? (
                    <ul className={s['reasons']}>
                      {selectedAlert.reputation_reasons.map((reason) => (
                        <li key={reason}>{reason}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className={s['muted']}>No active reputation reasons.</p>
                  )}
                </div>

                <div className={s['sheet__section']}>
                  <p className={s['section-label']}>Enforcement</p>

                  {selectedAlert.alert_hold_active && (
                    <div id={holdNoteId} className={s['hold-callout']} role="note">
                      <span className={s['hold-callout__icon']}>
                        <Icon name="lock" />
                      </span>
                      <p>
                        {selectedRow.pendingReview > 0
                          ? `Alert hold active — ${selectedRow.pendingReview} alert(s) pending review (${selectedAlert.unresolved_alert_count} unresolved, ${selectedAlert.malicious_alert_count} malicious, ${selectedAlert.safe_alert_count} safe). Mark all alerts safe before releasing.`
                          : 'Alert hold active — older unresolved/malicious alert(s) pending review. Mark all alerts safe before releasing.'}
                      </p>
                    </div>
                  )}

                  <div className={s['action-zone']}>
                    {selectedRow.blocked ? (
                      selectedAlert.alert_hold_active ? (
                        <button
                          key="hold"
                          type="button"
                          className={cx('btn btn--sm', s['hold-btn'])}
                          disabled
                          title="Alert hold active — mark all alerts safe before releasing"
                          aria-describedby={holdNoteId}
                        >
                          Release block
                        </button>
                      ) : (
                        <button
                          key="release"
                          type="button"
                          className={cx('btn btn--sm', selectedIpBusy && 'btn--busy')}
                          disabled={selectedIpBusy}
                          onClick={() => releaseIp(selectedAlert)}
                        >
                          Release block
                        </button>
                      )
                    ) : (
                      <button
                        key="block"
                        type="button"
                        className={cx('btn btn--sm btn--danger', selectedIpBusy && 'btn--busy')}
                        disabled={selectedIpBusy}
                        onClick={(event) => {
                          const trigger = event.currentTarget;
                          setPendingConfirm({
                            scope: 'ip',
                            busyKey: `ip:${selectedAlert.ip}`,
                            stateKey: selectedEnforcementKey,
                            prompt: `Manually block ${selectedAlert.ip}?`,
                            tone: 'danger',
                            trigger,
                            execute: () => blockOrConfirmOverride(selectedAlert, trigger),
                          });
                        }}
                      >
                        Manual block IP
                      </button>
                    )}
                  </div>

                  {session.isAdmin && (
                    <div className={s['admin-zone']}>
                      <p className={s['section-label']}>Admin controls</p>
                      <div className={s['action-zone']}>
                        {selectedRow.blocked && selectedAlert.alert_hold_active && (
                          <button
                            key="force_unblock"
                            type="button"
                            className={cx(
                              'btn btn--sm btn--warning',
                              selectedIpBusy && 'btn--busy',
                            )}
                            disabled={selectedIpBusy}
                            onClick={(event) =>
                              requestIpControl(
                                selectedAlert,
                                'force_unblock',
                                `Force release ${selectedAlert.ip} while alert hold is active?`,
                                'warning',
                                event.currentTarget,
                              )
                            }
                          >
                            Force release
                          </button>
                        )}
                        {selectedRow.trusted ? (
                          <button
                            key="clear_trust"
                            type="button"
                            className={cx('btn btn--sm', selectedIpBusy && 'btn--busy')}
                            disabled={selectedIpBusy}
                            onClick={(event) =>
                              requestIpControl(
                                selectedAlert,
                                'clear_trust',
                                `Remove trust for ${selectedAlert.ip}?`,
                                'default',
                                event.currentTarget,
                              )
                            }
                          >
                            Remove trust
                          </button>
                        ) : (
                          <button
                            key="trust"
                            type="button"
                            className={cx('btn btn--sm', selectedIpBusy && 'btn--busy')}
                            disabled={selectedIpBusy}
                            onClick={(event) =>
                              requestIpControl(
                                selectedAlert,
                                'trust',
                                `Trust ${selectedAlert.ip} and exempt it from auto-blocking?`,
                                'default',
                                event.currentTarget,
                              )
                            }
                          >
                            Trust IP
                          </button>
                        )}
                        {selectedRow.suppressed ? (
                          <button
                            key="clear_override"
                            type="button"
                            className={cx('btn btn--sm', selectedIpBusy && 'btn--busy')}
                            disabled={selectedIpBusy}
                            onClick={(event) =>
                              requestIpControl(
                                selectedAlert,
                                'clear_override',
                                `End auto-block suppression for ${selectedAlert.ip}?`,
                                'default',
                                event.currentTarget,
                              )
                            }
                          >
                            End suppression
                          </button>
                        ) : (
                          <button
                            key="suppress"
                            type="button"
                            className={cx('btn btn--sm', selectedIpBusy && 'btn--busy')}
                            disabled={selectedIpBusy}
                            onClick={(event) =>
                              requestIpControl(
                                selectedAlert,
                                'suppress_auto_block',
                                `Suppress auto-blocking for ${selectedAlert.ip} for 1 hour?`,
                                'default',
                                event.currentTarget,
                              )
                            }
                          >
                            Suppress 1h
                          </button>
                        )}
                      </div>
                    </div>
                  )}

                  {pendingConfirm?.scope === 'ip' && (
                    <InlineConfirmBar
                      confirm={pendingConfirm}
                      busy={selectedIpBusy}
                      cancelRef={cancelConfirmRef}
                      onCancel={() => cancelConfirm(true)}
                      onConfirm={executeConfirm}
                    />
                  )}
                </div>
              </section>
            )}
          </div>

          {loadFailed && currentView && (
            <p className={s['alerts__stale']} role="status">
              Refresh failed — showing last loaded alerts.
            </p>
          )}

          <div className={s['legend']} role="group" aria-label="Keyboard shortcuts">
            <span>J/K move · U/S/M verdict · / filter · {paletteShortcut()} jump</span>
            <button
              type="button"
              className={cx('btn btn--sm', s['legend__toggle'])}
              aria-pressed={shortcutsEnabled}
              onClick={() => setShortcutsEnabled((on) => !on)}
            >
              Shortcuts: {shortcutsEnabled ? 'On' : 'Off'}
            </button>
          </div>
        </section>
      </main>
    </>
  );
}
