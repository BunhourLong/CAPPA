import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useLocation, useSearchParams } from 'react-router';

import {
  confidenceLevel,
  describeAttack,
  isBlocked,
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
  severityTone,
  stateTone,
  type Tone,
} from '../core/format';
import type { Alert, AlertFilters, AlertStatus, AlertsView, IpControlAction } from '../core/models';
import { useSession } from '../core/session';
import { ApiError, apiErrorMessage, siemApi } from '../core/siem-api';
import { usePoll } from '../core/use-poll';
import { AppHeader } from '../shared/AppHeader';
import s from './AlertsPage.module.css';

const POLL_MS = 5_000;
const IP_FILTER_DEBOUNCE_MS = 600;
const EXPANDED_STORAGE_KEY = 'cybersiem-expanded-alerts';
const CLEAR_ALL_KEY = 'all-alerts';

const EMPTY_FILTERS: AlertFilters = {
  type: '',
  severity: '',
  status: '',
  ip: '',
  blockedOnly: false,
};

const STATUS_ACTIONS: readonly { status: AlertStatus; label: string }[] = [
  { status: 'unresolved', label: 'Unresolved' },
  { status: 'safe', label: 'Safe' },
  { status: 'malicious', label: 'Malicious' },
];

const STATUS_TONES: Record<AlertStatus, Tone> = {
  unresolved: 'amber',
  safe: 'emerald',
  malicious: 'red',
};

function filtersFromQuery(params: URLSearchParams): AlertFilters {
  return {
    type: params.get('type') ?? '',
    severity: params.get('severity') ?? '',
    status: params.get('status') ?? '',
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

function loadExpandedIds(): ReadonlySet<number> {
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(EXPANDED_STORAGE_KEY) ?? '[]');
    return new Set(Array.isArray(stored) ? stored.map(Number).filter(Number.isFinite) : []);
  } catch {
    return new Set();
  }
}

const tone = (value: Tone) => `tone-${value}`;

function toRow(alert: Alert) {
  const confidence = confidenceLevel(alert.confidence);
  // Confidence levels reuse the severity colours (high = red, medium = amber).
  const confidenceTone = severityTone(confidence, 'muted');
  return {
    alert,
    stateLabel: alert.current_state || 'trusted',
    stateTone: (alert.current_state === 'unknown'
      ? 'strong'
      : stateTone(alert.current_state, 'emerald')) as Tone,
    severityTone: severityTone(alert.severity, 'strong'),
    statusTone: STATUS_TONES[alert.status] ?? 'emerald',
    confidence,
    confidenceTone,
    confidenceDetailTone: (confidenceTone === 'muted' ? 'strong' : confidenceTone) as Tone,
    description: describeAttack(alert.type),
    evidence: observedEvidence(alert.metadata),
    metadata: metadataEntries(alert.metadata),
    location: joinPresent([alert.city, alert.subdivision, alert.country]),
    nonPublicScope: alert.ip_scope && alert.ip_scope !== 'public' ? alert.ip_scope : null,
    enforcement:
      (alert.current_state || alert.reputation_status || 'trusted') +
      (alert.blocked_reason ? ` (${humanize(alert.blocked_reason)})` : ''),
    enforcementWindow: enforcementWindow(alert, 'blocked ') ?? 'no active timer',
    analystControls: alert.whitelist ? 'whitelisted' : alert.analyst_override || 'none',
    blocked: isBlocked(alert),
    trusted: isTrusted(alert),
    suppressed: isSuppressed(alert),
    pendingReview: pendingReviewCount(alert),
  };
}

type Row = ReturnType<typeof toRow>;

function AlertDetails({ row }: { row: Row }) {
  const { alert } = row;
  return (
    <tr className={s['alert-details']}>
      <td colSpan={12}>
        <div className={s['details-grid']}>
          <div>
            <p className={s['details__label']}>Source IP</p>
            <p className={cx(s['details__value'], 'mono')}>{alert.ip}</p>
          </div>
          <div>
            <p className={s['details__label']}>Approximate location</p>
            {row.location ? (
              <p className={s['details__value']}>{row.location}</p>
            ) : (
              <p className={cx(s['details__value'], s['details__value--muted'])}>
                {row.nonPublicScope ? `Unavailable for ${row.nonPublicScope} IPs` : 'Unavailable'}
              </p>
            )}
          </div>
          <div>
            <p className={s['details__label']}>Endpoint</p>
            <p className={cx(s['details__value'], 'mono')}>{alert.endpoint}</p>
          </div>
          <div>
            <p className={s['details__label']}>Attack type</p>
            <p className={s['details__value']}>{alert.type}</p>
          </div>
          <div>
            <p className={s['details__label']}>Confidence</p>
            <p className={cx(s['details__value'], tone(row.confidenceDetailTone))}>
              {alert.confidence}% — {row.confidence}
            </p>
          </div>
          <div>
            <p className={s['details__label']}>IP enforcement</p>
            <p className={s['details__value']}>{row.enforcement}</p>
          </div>
          <div>
            <p className={s['details__label']}>Alert hold</p>
            {alert.alert_hold_active && row.pendingReview === 0 ? (
              <p className={cx(s['details__value'], s['details__value--alarm'])}>
                Active — older unresolved/malicious alert(s) pending review
              </p>
            ) : alert.alert_hold_active ? (
              <p className={cx(s['details__value'], s['details__value--alarm'])}>
                Active — {row.pendingReview} alert(s) pending review ({alert.unresolved_alert_count}{' '}
                unresolved, {alert.malicious_alert_count} malicious, {alert.safe_alert_count} safe)
              </p>
            ) : alert.safe_alert_count > 0 ? (
              <p className={cx(s['details__value'], 'tone-emerald')}>
                Cleared — all {alert.safe_alert_count} alert(s) safe
              </p>
            ) : (
              <p className={cx(s['details__value'], 'tone-emerald')}>Inactive</p>
            )}
          </div>
          <div>
            <p className={s['details__label']}>Current score</p>
            <p className={s['details__value']}>{formatScore(alert.current_score)}</p>
          </div>
          <div>
            <p className={s['details__label']}>GeoIP accuracy</p>
            {alert.accuracy_radius_km ? (
              <p className={s['details__value']}>{alert.accuracy_radius_km} km radius</p>
            ) : (
              <p className={cx(s['details__value'], s['details__value--muted'])}>
                {row.nonPublicScope ? `Skipped for ${row.nonPublicScope} IP` : 'Unknown'}
              </p>
            )}
          </div>
          <div>
            <p className={s['details__label']}>Enforcement windows</p>
            <p className={s['details__value']}>{row.enforcementWindow}</p>
          </div>
          <div>
            <p className={s['details__label']}>Analyst controls</p>
            <p className={s['details__value']}>{row.analystControls}</p>
          </div>
          <div>
            <p className={s['details__label']}>Block count / streak</p>
            <p className={s['details__value']}>
              {alert.block_count} blocks, {alert.offense_streak} streak
            </p>
          </div>
        </div>

        <div className={s['details__section']}>
          <p className={s['details__label']}>Description</p>
          <p className={s['details__value']}>{row.description}</p>
        </div>

        {row.evidence && (
          <div className={s['details__section']}>
            <p className={s['details__label']}>Observed payload / evidence</p>
            <pre className={s['details__evidence']}>{row.evidence}</pre>
          </div>
        )}

        {row.metadata.length > 0 && (
          <div className={s['details__section']}>
            <p className={s['details__label']}>Detection metadata</p>
            <dl className={s['metadata-grid']}>
              {row.metadata.map((entry) => (
                <div key={entry.key} className={s['metadata-grid__item']}>
                  <dt>{entry.key}</dt>
                  <dd title={entry.value}>{entry.value}</dd>
                </div>
              ))}
            </dl>
          </div>
        )}

        <div className={s['details__section']}>
          <p className={s['details__label']}>Reputation reasons</p>
          {alert.reputation_reasons.length ? (
            <p className={s['details__value']}>{alert.reputation_reasons.join(', ')}</p>
          ) : (
            <p className={cx(s['details__value'], s['details__value--muted'])}>
              No active reputation reasons.
            </p>
          )}
        </div>
      </td>
    </tr>
  );
}

export default function AlertsPage() {
  const session = useSession();
  const [params, setParams] = useSearchParams();
  const { key } = useLocation();
  const query = params.toString();
  // The URL is the source of truth for applied filters, so a filtered view is shareable.
  const filters = useMemo(() => filtersFromQuery(new URLSearchParams(query)), [query]);
  const [ipDraft, setIpDraft] = useState(filters.ip);
  const [view, setView] = useState<AlertsView | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<ReadonlySet<number>>(loadExpandedIds);
  const [busy, setBusy] = useState<ReadonlySet<string>>(new Set());
  // Synchronous twin of `busy`: two clicks before the next render must not both start.
  const busyRef = useRef(new Set<string>());

  useEffect(() => {
    document.title = 'Cappa Alerts';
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

  // Dropdowns and the checkbox apply at once; the IP box waits for typing to pause.
  useEffect(() => {
    if (ipDraft.trim() === filters.ip) return;
    const timer = setTimeout(() => applyLatest.current({}), IP_FILTER_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [ipDraft, filters.ip]);

  useEffect(() => {
    try {
      localStorage.setItem(EXPANDED_STORAGE_KEY, JSON.stringify([...expanded]));
    } catch {
      // Storage can be unavailable (private mode); expansion just won't persist.
    }
  }, [expanded]);

  const loadAlerts = useCallback(
    (signal: AbortSignal) => siemApi.alerts(filters, signal),
    [filters],
  );

  const reload = usePoll(loadAlerts, POLL_MS, (next) => {
    setLoadFailed(!next);
    if (!next) return;
    setView(next);
    // Drop remembered expansions for alerts no longer in the list.
    const visible = new Set(next.alerts.map((alert) => alert.id));
    setExpanded((ids) => {
      const kept = [...ids].filter((id) => visible.has(id));
      return kept.length === ids.size ? ids : new Set(kept);
    });
  });

  const rows = useMemo(() => (view?.alerts ?? []).map(toRow), [view]);
  const isFiltered = filtersToQuery(filters).size > 0;

  /** Known types, plus the active filter so a URL-provided type stays selected. */
  const types = view?.alert_types ?? [];
  const alertTypes =
    filters.type && !types.includes(filters.type) ? [...types, filters.type] : types;

  /** Buttons sharing a busy key are disabled while it runs, so an action cannot start twice. */
  async function run(key: string, action: () => Promise<unknown>): Promise<void> {
    if (busyRef.current.has(key)) return;
    busyRef.current.add(key);
    setBusy(new Set(busyRef.current));
    setActionError(null);
    try {
      await action();
      reload();
    } catch (error) {
      // 401/403 are handled globally by the API client's auth redirects.
      if (!(error instanceof ApiError && (error.status === 401 || error.status === 403))) {
        setActionError(apiErrorMessage(error));
        reload();
      }
    } finally {
      busyRef.current.delete(key);
      setBusy(new Set(busyRef.current));
    }
  }

  const setStatus = (alert: Alert, status: AlertStatus) =>
    void run(`alert:${alert.id}`, () => siemApi.setAlertStatus(alert.id, status));
  const blockIp = (alert: Alert) =>
    void run(`ip:${alert.ip}`, () => siemApi.blockIp(alert.ip, alert.endpoint));
  const releaseIp = (alert: Alert) => void run(`ip:${alert.ip}`, () => siemApi.releaseIp(alert.ip));
  const controlIp = (alert: Alert, action: IpControlAction) =>
    void run(`ip:${alert.ip}`, () => siemApi.ipControl(alert.ip, action));

  function clearAllAlerts(): void {
    if (window.confirm('Delete ALL alerts permanently? This cannot be undone.')) {
      void run(CLEAR_ALL_KEY, siemApi.clearAlerts);
    }
  }

  function clearFilters(): void {
    setIpDraft('');
    setParams(new URLSearchParams(), { replace: true });
  }

  function toggle(alertId: number): void {
    setExpanded((ids) => {
      const next = new Set(ids);
      if (!next.delete(alertId)) next.add(alertId);
      return next;
    });
  }

  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    applyFilters({});
  }

  const clearBusy = busy.has(CLEAR_ALL_KEY);

  return (
    <>
      <AppHeader subtitle="Alert operations" />

      <main className={cx('container', s['alerts'])}>
        <section className="panel">
          <div className="panel__header">
            <h2 className="panel__title">Alerts</h2>
            <div className={s['alerts__meta']}>
              <p className={s['alerts__live']}>
                {view?.blocked_ip_count ?? 0} blocked IPs — live, refreshes every 5s
              </p>
              {session.isAdmin && (
                <button
                  type="button"
                  className={cx('btn btn--sm btn--danger', clearBusy && 'btn--busy')}
                  disabled={clearBusy}
                  onClick={clearAllAlerts}
                >
                  Clear all alerts
                </button>
              )}
            </div>
          </div>

          {actionError && (
            <div className={cx('notice', s['alerts__error'])} role="alert">
              <span>{actionError}</span>
              <button
                type="button"
                className={s['alerts__dismiss']}
                aria-label="Dismiss"
                onClick={() => setActionError(null)}
              >
                ×
              </button>
            </div>
          )}

          {/* Filter bar */}
          <form className={s['filters']} onSubmit={submit} role="search" aria-label="Filter alerts">
            <div className="field">
              <label className="field__label" htmlFor="filter-type">
                Type
              </label>
              <select
                id="filter-type"
                className="control"
                value={filters.type}
                onChange={(e) => applyFilters({ type: e.target.value })}
              >
                <option value="">All types</option>
                {alertTypes.map((type) => (
                  <option key={type} value={type}>
                    {humanize(type)}
                  </option>
                ))}
              </select>
            </div>

            <div className="field">
              <label className="field__label" htmlFor="filter-severity">
                Severity
              </label>
              <select
                id="filter-severity"
                className="control"
                value={filters.severity}
                onChange={(e) => applyFilters({ severity: e.target.value })}
              >
                <option value="">All severities</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            <div className="field">
              <label className="field__label" htmlFor="filter-status">
                Status
              </label>
              <select
                id="filter-status"
                className="control"
                value={filters.status}
                onChange={(e) => applyFilters({ status: e.target.value })}
              >
                <option value="">All statuses</option>
                <option value="unresolved">Unresolved</option>
                <option value="malicious">Malicious</option>
                <option value="safe">Safe</option>
              </select>
            </div>

            <div className="field">
              <label className="field__label" htmlFor="filter-ip">
                IP
              </label>
              <input
                id="filter-ip"
                type="text"
                className={cx('control', s['filters__ip'])}
                placeholder="Filter by IP…"
                autoComplete="off"
                value={ipDraft}
                onChange={(e) => setIpDraft(e.target.value)}
              />
            </div>

            <div className="field">
              <span className="field__label">Blocked only</span>
              <label className={s['filters__check']}>
                <input
                  type="checkbox"
                  checked={filters.blockedOnly}
                  onChange={(e) => applyFilters({ blockedOnly: e.target.checked })}
                />
                <span>Blocked</span>
              </label>
            </div>

            {isFiltered && (
              <button
                type="button"
                className={cx('btn', s['filters__clear'])}
                onClick={clearFilters}
              >
                Clear filters
              </button>
            )}

            <p className={s['filters__count']} aria-live="polite">
              {rows.length} result(s){' '}
              {isFiltered && <span className={s['filters__filtered']}>— filtered</span>}
            </p>
          </form>

          <div className="table-scroll">
            <table className={cx('data-table', s['alerts-table'])}>
              <thead>
                <tr>
                  <th scope="col">ID</th>
                  <th scope="col">Created (UTC)</th>
                  <th scope="col">IP</th>
                  <th scope="col">State</th>
                  <th scope="col">Score</th>
                  <th scope="col">Endpoint</th>
                  <th scope="col">Type</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Conf.</th>
                  <th scope="col">Status</th>
                  <th scope="col">Message</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => {
                  const { alert } = row;
                  const open = expanded.has(alert.id);
                  const ipBusy = busy.has(`ip:${alert.ip}`);
                  const alertBusy = busy.has(`alert:${alert.id}`);
                  const ipButton = (label: string, onClick: () => void, extra?: string) => (
                    <button
                      type="button"
                      className={cx('btn btn--sm', extra, ipBusy && 'btn--busy')}
                      disabled={ipBusy}
                      onClick={onClick}
                    >
                      {label}
                    </button>
                  );

                  return (
                    <Fragment key={alert.id}>
                      <tr
                        className={cx(s['alert-row'], open && s['alert-row--open'])}
                        onClick={() => toggle(alert.id)}
                      >
                        <td className={cx('nowrap', s['alert-row__id'])}>
                          <button
                            type="button"
                            className={s['alert-row__toggle']}
                            aria-expanded={open}
                            aria-label={`${open ? 'Hide' : 'Show'} details for alert ${alert.id}`}
                            onClick={(event) => {
                              event.stopPropagation();
                              toggle(alert.id);
                            }}
                          >
                            {open ? '-' : '+'}
                          </button>
                          {alert.id}
                        </td>
                        <td className="nowrap tone-muted">
                          {formatUtcTimestamp(alert.created_at)}
                        </td>
                        <td className="nowrap mono tone-soft">{alert.ip}</td>
                        <td className={tone(row.stateTone)}>{row.stateLabel}</td>
                        <td className="nowrap tone-strong">{formatScore(alert.current_score)}</td>
                        <td className="mono tone-soft">{alert.endpoint}</td>
                        <td className="tone-soft">{alert.type}</td>
                        <td className={tone(row.severityTone)}>{alert.severity}</td>
                        <td
                          className={cx(
                            'nowrap',
                            s['alert-row__confidence'],
                            tone(row.confidenceTone),
                          )}
                        >
                          {alert.confidence}%
                        </td>
                        <td className={tone(row.statusTone)}>{alert.status}</td>
                        <td className={cx('tone-soft', s['alert-row__message'])}>
                          {alert.message}
                        </td>
                        <td
                          className={s['alert-row__actions']}
                          onClick={(event) => event.stopPropagation()}
                        >
                          <div
                            className={s['status-actions']}
                            role="group"
                            aria-label="Alert status"
                          >
                            {STATUS_ACTIONS.map((action) => {
                              const current = alert.status === action.status;
                              return (
                                <button
                                  key={action.status}
                                  type="button"
                                  className={cx(
                                    'btn btn--sm',
                                    s['status-btn'],
                                    current && s[`status-btn--${action.status}`],
                                    alertBusy && 'btn--busy',
                                  )}
                                  aria-pressed={current}
                                  disabled={current || alertBusy}
                                  onClick={() => setStatus(alert, action.status)}
                                >
                                  {action.label}
                                </button>
                              );
                            })}
                          </div>

                          <div className={s['ip-actions']}>
                            {row.blocked ? (
                              alert.alert_hold_active ? (
                                <>
                                  <button
                                    type="button"
                                    className={cx('btn btn--sm', s['hold-btn'])}
                                    disabled
                                    title="Alert hold active — mark all alerts safe before releasing"
                                  >
                                    {row.pendingReview > 0
                                      ? `Hold active (${row.pendingReview} pending)`
                                      : 'Hold active (older alert pending)'}
                                  </button>
                                  {session.isAdmin &&
                                    ipButton(
                                      'Force release (admin)',
                                      () => controlIp(alert, 'force_unblock'),
                                      'btn--warning',
                                    )}
                                </>
                              ) : (
                                ipButton('Release block', () => releaseIp(alert))
                              )
                            ) : (
                              ipButton('Manual block IP', () => blockIp(alert))
                            )}

                            {session.isAdmin && (
                              <>
                                {row.trusted
                                  ? ipButton('Remove trust', () => controlIp(alert, 'clear_trust'))
                                  : ipButton('Trust IP', () => controlIp(alert, 'trust'))}
                                {row.suppressed
                                  ? ipButton('End suppression', () =>
                                      controlIp(alert, 'clear_override'),
                                    )
                                  : ipButton('Suppress 1h', () =>
                                      controlIp(alert, 'suppress_auto_block'),
                                    )}
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                      {open && <AlertDetails row={row} />}
                    </Fragment>
                  );
                })}
                {!rows.length && (
                  <tr>
                    <td colSpan={12} className={cx('empty-cell', s['alerts__empty'])}>
                      {view
                        ? 'No alerts found.'
                        : loadFailed
                          ? 'Alerts are unavailable. Retrying every 5 seconds…'
                          : 'Loading alerts…'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {loadFailed && view && (
            <p className={s['alerts__stale']} role="status">
              Refresh failed — showing last loaded alerts.
            </p>
          )}
        </section>
      </main>
    </>
  );
}
