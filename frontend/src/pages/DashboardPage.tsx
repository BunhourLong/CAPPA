import { useEffect, useState } from 'react';
import { Link } from 'react-router';

import {
  cx,
  enforcementWindow,
  formatScore,
  formatUtcHour,
  formatUtcTimestamp,
  humanize,
  percentOf,
  severityTone,
  stateTone,
  type Tone,
} from '../core/format';
import type { BlockedIp, DashboardView, MapPoint } from '../core/models';
import { siemApi } from '../core/siem-api';
import { usePoll } from '../core/use-poll';
import { AppHeader } from '../shared/AppHeader';
import s from './DashboardPage.module.css';
import { AttackMap } from './dashboard/AttackMap';

const REFRESH_MS = 15_000;

/** Bar fill colour for a reputation state (brighter than the text tone). */
function stateBar(state: string): string {
  switch (state) {
    case 'blocked':
      return 'red';
    case 'throttled':
      return 'orange';
    case 'suspicious':
      return 'amber';
    default:
      return 'zinc';
  }
}

function severityBar(severity: string): string {
  switch (severity) {
    case 'high':
      return 'red';
    case 'medium':
      return 'amber';
    default:
      return 'emerald';
  }
}

const tone = (value: Tone) => `tone-${value}`;
const bar = (color: string) => cx(s['bar__fill'], s[`bar__fill--${color}`]);

function blockCountdown(blocked: BlockedIp): string {
  return blocked.block_countdown_seconds && blocked.block_countdown_seconds > 0
    ? `${blocked.block_countdown_seconds}s`
    : 'until analyst review';
}

function Analytics({ view, loadFailed }: { view: DashboardView; loadFailed: boolean }) {
  const { alert_type_counts, severity_counts, top_ips, alerts_per_hour } = view.analytics;

  const categoryMax = Math.max(1, ...alert_type_counts.map((row) => row.count));
  const severityTotal = severity_counts.reduce((sum, row) => sum + row.count, 0);
  const ipMax = Math.max(1, ...top_ips.map((row) => row.alert_count));
  const hourMax = Math.max(1, ...alerts_per_hour.map((row) => row.count));
  const hourTotal = alerts_per_hour.reduce((sum, row) => sum + row.count, 0);

  return (
    <section className="panel">
      <div className="panel__header">
        <h2 className="panel__title">
          Analytics <span className={s['dashboard__window']}>— last 24 h</span>
        </h2>
        {loadFailed && (
          <span className={s['dashboard__stale']} role="status">
            Refresh failed — showing last loaded data
          </span>
        )}
      </div>

      <div className={cx(s['dashboard__grid'], s['dashboard__grid--four'], s['dashboard__pad'])}>
        <div className="card">
          <h3 className="card__title">Top attack categories</h3>
          <ul className={s['bars']}>
            {alert_type_counts.slice(0, 6).map((row) => (
              <li key={row.type}>
                <div className={s['bars__label']}>
                  <span className={s['bars__name']} title={row.type}>
                    {humanize(row.type)}
                  </span>
                  <span className="tone-muted">{row.count}</span>
                </div>
                <div className={s['bar']}>
                  <div
                    className={bar('amber')}
                    style={{ width: `${percentOf(row.count, categoryMax)}%` }}
                  ></div>
                </div>
              </li>
            ))}
            {!alert_type_counts.length && (
              <li className={s['dashboard__empty']}>No alerts in last 24h.</li>
            )}
          </ul>
        </div>

        <div className="card">
          <h3 className="card__title">Severity distribution</h3>
          <ul className={cx(s['bars'], s['bars--roomy'])}>
            {severity_counts.map((row) => {
              const percent = percentOf(row.count, severityTotal);
              return (
                <li key={row.severity}>
                  <div className={s['bars__label']}>
                    <span className={tone(severityTone(row.severity, 'soft'))}>{row.severity}</span>
                    <span className="tone-muted">
                      {row.count} <span className={s['dashboard__faint']}>({percent}%)</span>
                    </span>
                  </div>
                  <div className={s['bar']}>
                    <div
                      className={bar(severityBar(row.severity))}
                      style={{ width: `${percent}%` }}
                    ></div>
                  </div>
                </li>
              );
            })}
            {!severity_counts.length && (
              <li className={s['dashboard__empty']}>No alerts in last 24h.</li>
            )}
          </ul>
          {severityTotal > 0 && (
            <p className={s['dashboard__footnote']}>{severityTotal} total alerts</p>
          )}
        </div>

        <div className="card">
          <h3 className="card__title">Top IPs by alerts</h3>
          <ul className={cx(s['bars'], s['bars--compact'])}>
            {top_ips.slice(0, 8).map((row) => (
              <li key={row.ip}>
                <div className={s['bars__label']}>
                  <span className={cx('mono', s['bars__name'], s['bars__name--ip'])} title={row.ip}>
                    {row.ip}
                  </span>
                  <span className={s['bars__meta']}>
                    <span className={tone(stateTone(row.current_state, 'muted'))}>
                      {row.current_state}
                    </span>
                    <span className={s['dashboard__dim']}>{row.alert_count}</span>
                  </span>
                </div>
                <div className={cx(s['bar'], s['bar--thin'])}>
                  <div
                    className={bar(stateBar(row.current_state))}
                    style={{ width: `${percentOf(row.alert_count, ipMax)}%` }}
                  ></div>
                </div>
              </li>
            ))}
            {!top_ips.length && <li className={s['dashboard__empty']}>No data.</li>}
          </ul>
        </div>

        <div className="card">
          <h3 className="card__title">Alerts over time</h3>
          {alerts_per_hour.length ? (
            <>
              <div className={s['histogram']}>
                {alerts_per_hour.map((row) => (
                  <div
                    key={row.hour}
                    className={s['histogram__bar']}
                    style={{ height: `${Math.max(percentOf(row.count, hourMax), 4)}%` }}
                    title={`${formatUtcHour(row.hour)} — ${row.count} alert(s)`}
                  ></div>
                ))}
              </div>
              <div className={s['histogram__axis']}>
                <span>{formatUtcHour(alerts_per_hour.at(0)?.hour)}</span>
                <span>{formatUtcHour(alerts_per_hour.at(-1)?.hour)}</span>
              </div>
              <p className={s['dashboard__footnote']}>
                {hourTotal} alerts across {alerts_per_hour.length} hour(s) · UTC
              </p>
            </>
          ) : (
            <p className={cx(s['dashboard__empty'], s['dashboard__empty--spaced'])}>
              No alerts in last 24h.
            </p>
          )}
        </div>
      </div>
    </section>
  );
}

function Overview({
  view,
  mapPoints,
  mapFailed,
}: {
  view: DashboardView;
  mapPoints: MapPoint[] | null;
  mapFailed: boolean;
}) {
  const summary = view.alert_summary;
  const snapshot: { label: string; value: number; tone: Tone }[] = [
    { label: 'Loaded alerts', value: summary.loaded, tone: 'bright' },
    { label: 'Blocked IPs', value: view.blocked_ips.length, tone: 'red' },
    { label: 'Unresolved', value: summary.unresolved, tone: 'amber' },
    { label: 'Malicious', value: summary.malicious, tone: 'red' },
    { label: 'Safe', value: summary.safe, tone: 'emerald' },
  ];
  const reputationStates: { key: string; label: string; tone: Tone }[] = [
    { key: 'trusted', label: 'Trusted', tone: 'emerald' },
    { key: 'unknown', label: 'Unknown', tone: 'bright' },
    { key: 'suspicious', label: 'Suspicious', tone: 'amber' },
    { key: 'throttled', label: 'Throttled', tone: 'orange' },
    { key: 'blocked', label: 'Blocked', tone: 'red' },
  ];

  return (
    <section className="panel">
      <div className="panel__header">
        <h2 className="panel__title">Overview</h2>
      </div>

      <div className={s['dashboard__pad']}>
        <div className={cx('card', s['card--flush'])}>
          <div className={s['dashboard__map-header']}>
            <div>
              <h3 className="card__title">Attack map</h3>
              <p className="card__subtitle">
                Recent alerts mapped to approximate public IP locations
              </p>
            </div>
            <Link to="/alerts" className="btn">
              Open alerts
            </Link>
          </div>
          <AttackMap points={mapPoints} failed={mapFailed} />
        </div>
      </div>

      <div
        className={cx(
          s['dashboard__grid'],
          s['dashboard__grid--four'],
          s['dashboard__pad'],
          s['dashboard__pad--tight'],
        )}
      >
        <div className="card">
          <h3 className="card__title">Recent alert snapshot</h3>
          <dl className={s['stats']}>
            {snapshot.map((row) => (
              <div key={row.label} className={s['stats__row']}>
                <dt>{row.label}</dt>
                <dd className={tone(row.tone)}>{row.value}</dd>
              </div>
            ))}
          </dl>
          <Link to="/alerts" className={cx('btn', s['dashboard__cta'])}>
            Open alerts page
          </Link>
        </div>

        <div className="card">
          <h3 className="card__title">Reputation states</h3>
          <dl className={s['stats']}>
            {reputationStates.map((row) => (
              <div key={row.key} className={s['stats__row']}>
                <dt>{row.label}</dt>
                <dd className={tone(row.tone)}>{view.state_counts[row.key] ?? 0}</dd>
              </div>
            ))}
          </dl>
        </div>

        <div className={cx('card', s['dashboard__wide'])}>
          <div className={s['card__heading']}>
            <div>
              <h3 className="card__title">Top offenders</h3>
              <p className="card__subtitle">Highest current scores and enforcement context</p>
            </div>
            <span className={s['dashboard__count']}>{view.top_offenders.length} IPs</span>
          </div>
          <div className={cx('table-scroll', s['card__table'])}>
            <table className={cx('data-table', s['compact-table'])}>
              <thead>
                <tr>
                  <th scope="col">IP</th>
                  <th scope="col">State</th>
                  <th scope="col">Score</th>
                  <th scope="col">Block window</th>
                  <th scope="col">Reasons</th>
                </tr>
              </thead>
              <tbody>
                {view.top_offenders.map((offender) => (
                  <tr key={offender.ip}>
                    <td className="mono tone-strong">{offender.ip}</td>
                    <td className={tone(stateTone(offender.current_state, 'strong'))}>
                      {offender.current_state}
                    </td>
                    <td className="tone-bright">{formatScore(offender.current_score)}</td>
                    <td className="tone-soft nowrap">{enforcementWindow(offender) ?? '-'}</td>
                    <td className="tone-muted">
                      {offender.reputation_reasons.length
                        ? offender.reputation_reasons.join(', ')
                        : 'No active reasons'}
                    </td>
                  </tr>
                ))}
                {!view.top_offenders.length && (
                  <tr>
                    <td colSpan={5} className="empty-cell">
                      No IP reputation data yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div
        className={cx(
          s['dashboard__grid'],
          s['dashboard__grid--split'],
          s['dashboard__pad'],
          s['dashboard__pad--tight'],
        )}
      >
        <div className="card">
          <div className={s['card__heading']}>
            <div>
              <h3 className="card__title">Recent reputation transitions</h3>
              <p className="card__subtitle">Automatic and analyst-driven state changes</p>
            </div>
            <span className={s['dashboard__count']}>{view.recent_transitions.length} entries</span>
          </div>
          <div className={cx('table-scroll', s['card__table'])}>
            <table className={cx('data-table', s['compact-table'])}>
              <thead>
                <tr>
                  <th scope="col">Time (UTC)</th>
                  <th scope="col">IP</th>
                  <th scope="col">Transition</th>
                  <th scope="col">Score</th>
                  <th scope="col">Reason</th>
                </tr>
              </thead>
              <tbody>
                {view.recent_transitions.map((transition) => (
                  <tr key={transition.id}>
                    <td className="tone-muted nowrap">
                      {formatUtcTimestamp(transition.created_at)}
                    </td>
                    <td className="mono tone-strong">{transition.ip}</td>
                    <td className="tone-soft">
                      {transition.old_state} -&gt; {transition.new_state}
                      <div className={s['dashboard__source']}>{transition.manual_or_auto}</div>
                    </td>
                    <td className="tone-soft nowrap">
                      {formatScore(transition.score_before)} -&gt;{' '}
                      {formatScore(transition.score_after)}
                    </td>
                    <td className="tone-muted">{humanize(transition.trigger_reason)}</td>
                  </tr>
                ))}
                {!view.recent_transitions.length && (
                  <tr>
                    <td colSpan={5} className="empty-cell">
                      No reputation transitions recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <h3 className="card__title">Current block countdowns</h3>
          <div className={s['countdowns']}>
            {view.blocked_ips.map((blocked) => (
              <div key={blocked.ip} className={s['countdown']}>
                <div className={s['countdown__row']}>
                  <span className="mono tone-strong">{blocked.ip}</span>
                  <span className={cx(s['countdown__kind'], blocked.manual_blocked && 'tone-red')}>
                    {blocked.manual_blocked ? 'manual' : 'auto'}
                  </span>
                </div>
                <div className={cx(s['countdown__row'], s['countdown__row--detail'])}>
                  <span className="tone-muted">{blocked.blocked_reason || 'blocked'}</span>
                  <span className="tone-red">{blockCountdown(blocked)}</span>
                </div>
              </div>
            ))}
            {!view.blocked_ips.length && (
              <p className={s['dashboard__empty']}>No IPs are currently blocked.</p>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}

export default function DashboardPage() {
  const [view, setView] = useState<DashboardView | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [mapPoints, setMapPoints] = useState<MapPoint[] | null>(null);
  const [mapFailed, setMapFailed] = useState(false);

  useEffect(() => {
    document.title = 'Cappa Dashboard';
  }, []);

  usePoll(siemApi.dashboard, REFRESH_MS, (next) => {
    // Keep showing the last good data if a refresh fails.
    if (next) setView(next);
    setLoadFailed(!next);
  });

  usePoll(siemApi.mapPoints, REFRESH_MS, (points) => {
    setMapFailed(!points);
    setMapPoints(points ?? []);
  });

  return (
    <>
      <AppHeader subtitle="Overview" />

      <main className={cx('container', s['dashboard'])}>
        {view ? (
          <>
            <Analytics view={view} loadFailed={loadFailed} />
            <Overview view={view} mapPoints={mapPoints} mapFailed={mapFailed} />
          </>
        ) : loadFailed ? (
          <div className="notice" role="alert">
            Dashboard data is unavailable. Retrying every 15 seconds…
          </div>
        ) : (
          <p className={s['dashboard__loading']} role="status">
            Loading dashboard…
          </p>
        )}
      </main>
    </>
  );
}
