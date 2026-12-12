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
} from '../core/format';
import { blockedLabel, isEnforced } from '../core/alert-insights';
import type {
  BlockedIp,
  DashboardStats,
  DashboardView,
  EnforcementMode,
  MapPoint,
} from '../core/models';
import { ALERT_PRESETS, alertIpPath } from '../core/shortcuts';
import { siemApi } from '../core/siem-api';
import { usePoll } from '../core/use-poll';
import { AppHeader } from '../shared/AppHeader';
import { useCommandPalette } from '../shared/CommandPalette';
import s from './DashboardPage.module.css';
import { AttackMap } from './dashboard/AttackMap';

const REFRESH_MS = 15_000;
const HOUR_MS = 3_600_000;
const STATES = [
  { state: 'trusted', label: 'Trusted', color: 'var(--safe)' },
  { state: 'unknown', label: 'Unknown', color: 'var(--unknown)' },
  { state: 'suspicious', label: 'Suspicious', color: 'var(--hold)' },
  { state: 'throttled', label: 'Throttled', color: 'var(--throttle)' },
  { state: 'blocked', label: 'Blocked', color: 'var(--crit)' },
];

function StateLabel({
  state,
  as: Label = 'span',
  label,
}: {
  state: string | null;
  as?: 'span' | 'dt';
  label?: string;
}) {
  const entry = STATES.find((row) => row.state === (state ?? 'unknown'));
  return (
    <Label className={s['state-label']}>
      <span
        aria-hidden="true"
        className={s['dot']}
        style={{ background: entry?.color ?? 'var(--unknown)' }}
      />
      {label ?? entry?.label ?? humanize(state)}
    </Label>
  );
}

function IpLink({ ip }: { ip: string }) {
  return (
    <Link className={cx('mono', s['ip-link'])} to={alertIpPath(ip)}>
      {ip}
    </Link>
  );
}

function ThreatPulse({ rows }: { rows: DashboardStats['alerts_per_hour'] }) {
  const [activeHour, setActiveHour] = useState<string | null>(null);
  const buckets = rows
    .map((row) => ({ ...row, time: Date.parse(row.hour) }))
    .filter((row) => Number.isFinite(row.time))
    .sort((a, b) => a.time - b.time);
  const start = buckets[0]?.time ?? 0;
  const hours = ((buckets.at(-1)?.time ?? start) - start) / HOUR_MS + 1;
  const midpoint = new Date(start + Math.floor((hours - 1) / 2) * HOUR_MS).toISOString();
  const spansDates =
    formatUtcTimestamp(buckets[0]?.hour).slice(0, 10) !==
    formatUtcTimestamp(buckets.at(-1)?.hour).slice(0, 10);
  const formatHour = (hour: string | undefined) =>
    spansDates ? formatUtcTimestamp(hour).slice(5, 16) : formatUtcHour(hour);
  const peak = buckets.reduce<(typeof buckets)[number] | null>(
    (highest, row) => (!highest || row.count > highest.count ? row : highest),
    null,
  );
  const activeIndex = buckets.findIndex((row) => row.hour === activeHour);
  const active = buckets[activeIndex];
  const readout = active
    ? `${formatHour(active.hour)} UTC: ${active.count} ${active.count === 1 ? 'alert' : 'alerts'}`
    : '';
  const total = buckets.reduce((sum, row) => sum + row.count, 0);

  return (
    <section aria-labelledby="threat-pulse">
      <div className={s['section-heading']}>
        <h2 id="threat-pulse">Threat Pulse</h2>
        <span className={s['detail']}>Last 24 h</span>
      </div>
      {peak ? (
        <>
          <div className={s['pulse-meta']}>
            {peak.count > 0 && (
              <strong>
                Peak: {peak.count} at {formatHour(peak.hour)} UTC
              </strong>
            )}
            <span className={s['detail']} aria-live="polite">
              {readout}
            </span>
          </div>
          <div
            className={s['pulse']}
            role="group"
            tabIndex={0}
            aria-label={`Threat Pulse, ${readout || 'hourly alerts in UTC'}`}
            aria-describedby="pulse-keys"
            onKeyDown={(event) => {
              if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
              event.preventDefault();
              const previous = event.key === 'ArrowLeft';
              const next =
                activeIndex < 0
                  ? previous
                    ? buckets.length - 1
                    : 0
                  : Math.max(0, Math.min(buckets.length - 1, activeIndex + (previous ? -1 : 1)));
              setActiveHour(buckets[next]?.hour ?? null);
            }}
          >
            <svg viewBox={`0 0 ${hours * 10} 100`} preserveAspectRatio="none" aria-hidden="true">
              {buckets.map((row) => {
                const x = (10 * (row.time - start)) / HOUR_MS;
                const height = (row.count / Math.max(peak.count, 1)) * 100;
                return (
                  <g key={row.hour} onPointerEnter={() => setActiveHour(row.hour)}>
                    <line
                      x1={x + 5}
                      x2={x + 5}
                      y1={0}
                      y2={100}
                      stroke="transparent"
                      strokeWidth={10}
                    />
                    <rect
                      x={x + 1}
                      y={100 - height}
                      width={8}
                      height={height}
                      fill={row === active || row === peak ? 'var(--crit)' : 'var(--ink)'}
                    >
                      <title>
                        {formatHour(row.hour)} — {row.count} alert(s)
                      </title>
                    </rect>
                  </g>
                );
              })}
            </svg>
            <div className={cx('mono', s['axis'])} aria-hidden="true">
              <span>{formatHour(buckets[0]?.hour)}</span>
              <span>{hours >= 3 && formatHour(midpoint)}</span>
              <span>{buckets.length > 1 && formatHour(buckets.at(-1)?.hour)}</span>
            </div>
          </div>
          <span id="pulse-keys" className="visually-hidden">
            Use the arrow keys to read hourly counts.
          </span>
          <p className={s['detail']}>
            {total} alerts across {buckets.length} hour(s) · UTC
          </p>
          <table className="visually-hidden">
            <caption>Hourly alert counts (UTC)</caption>
            <thead>
              <tr>
                <th scope="col">Hour</th>
                <th scope="col">Alerts</th>
              </tr>
            </thead>
            <tbody>
              {buckets.map((row) => (
                <tr key={row.hour}>
                  <th scope="row">{formatHour(row.hour)}</th>
                  <td>{row.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      ) : (
        <p className={s['empty']}>No alerts in last 24h.</p>
      )}
    </section>
  );
}

function SegmentedBar({ segments }: { segments: { count: number; color: string }[] }) {
  return (
    <div className={cx(s['bar'], s['segmented-bar'])} aria-hidden="true">
      {segments
        .filter(({ count }) => count > 0)
        .map(({ count, color }) => (
          <span key={color} style={{ flexGrow: count, background: color }} />
        ))}
    </div>
  );
}

function Verdict({ view }: { view: DashboardView }) {
  const { alert_summary: summary, blocked_ips } = view;
  const verdicts = [
    { label: 'Malicious', count: summary.malicious, color: 'var(--crit)' },
    { label: 'Unresolved', count: summary.unresolved, color: 'var(--hold)' },
    { label: 'Safe', count: summary.safe, color: 'var(--safe)' },
  ];
  const counts = [
    ...verdicts,
    {
      label: 'Blocked IPs',
      count: blocked_ips.filter((row) => isEnforced(row, view.enforcement_mode)).length,
    },
    { label: 'Loaded alerts', count: summary.loaded },
  ];
  return (
    <section aria-labelledby="verdict">
      <h2 id="verdict" className={s['section-heading']}>
        Verdict
      </h2>
      <dl className={s['verdict-counts']}>
        {counts.map(({ label, count }) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{count}</dd>
          </div>
        ))}
      </dl>
      <SegmentedBar segments={verdicts} />
      <div className={s['verdict-links']}>
        {ALERT_PRESETS.map(({ linkLabel, to }) => (
          <Link key={to} className="btn btn--sm" to={to}>
            {linkLabel}
          </Link>
        ))}
        <Link className="btn btn--sm" to="/alerts">
          Open alerts page
        </Link>
      </div>
    </section>
  );
}

function SeverityDistribution({ rows }: { rows: DashboardStats['severity_counts'] }) {
  const total = rows.reduce((sum, row) => sum + row.count, 0);
  return (
    <section>
      <h2 className={s['subheading']}>Severity distribution</h2>
      <ul className={s['bars']}>
        {rows.map(({ severity, count }) => {
          const percent = percentOf(count, total);
          const color =
            severity === 'high'
              ? 'var(--crit)'
              : severity === 'medium'
                ? 'var(--hold)'
                : 'var(--safe)';
          return (
            <li key={severity}>
              <div>
                <span className={s['severity']}>{severity}</span>
                <span className={s['detail']}>
                  {count} ({percent}%)
                </span>
              </div>
              <div className={s['bar']} aria-hidden="true">
                <span style={{ width: `${percent}%`, background: color }} />
              </div>
            </li>
          );
        })}
        {!rows.length && <li className={s['empty']}>No alerts in last 24h.</li>}
      </ul>
      {total > 0 && <p className={s['detail']}>{total} total alerts</p>}
    </section>
  );
}

function blockCountdown(blocked: BlockedIp): string {
  return blocked.block_countdown_seconds && blocked.block_countdown_seconds > 0
    ? `${blocked.block_countdown_seconds}s`
    : 'until analyst review';
}

function ActiveBlocks({ rows, mode }: { rows: BlockedIp[]; mode: EnforcementMode }) {
  return (
    <section>
      <div className={s['section-heading']}>
        <h2>{mode === 'observe' ? 'Block decisions' : 'Active Blocks'}</h2>
        <span className={s['detail']}>
          {rows.length} IPs · {mode === 'observe' ? 'Observe mode' : 'Enforce mode'}
        </span>
      </div>
      <ul className={s['blocks']}>
        {rows.map((row) => (
          <li key={row.ip}>
            <div>
              <IpLink ip={row.ip} />
              <span className={s['detail']}>{row.blocked_reason || 'blocked'}</span>
              {row.alert_hold_active && <span className={s['tag']}>Hold</span>}
            </div>
            <div>
              <span className={s['detail']}>{row.manual_blocked ? 'manual' : 'auto'}</span>
              <span className={s['tag']}>{blockedLabel(row, mode)}</span>
              <span>{blockCountdown(row)}</span>
            </div>
          </li>
        ))}
      </ul>
      {!rows.length && <p className={s['empty']}>No IPs are currently blocked.</p>}
    </section>
  );
}

function TopOffenders({
  rows,
  mode,
}: {
  rows: DashboardView['top_offenders'];
  mode: EnforcementMode;
}) {
  return (
    <section>
      <div className={s['subheading']}>
        <h2>Top offenders</h2>
        <span className={s['detail']}>{rows.length} IPs</span>
      </div>
      <p className={s['detail']}>Highest current scores and enforcement context</p>
      <div className="table-scroll">
        <table className={cx('data-table', s['ledger'])}>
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
            {rows.map((offender) => (
              <tr key={offender.ip}>
                <td>
                  <IpLink ip={offender.ip} />
                </td>
                <td>
                  <StateLabel
                    state={offender.current_state}
                    label={
                      offender.current_state === 'blocked'
                        ? blockedLabel(offender, mode)
                        : undefined
                    }
                  />
                </td>
                <td>{formatScore(offender.current_score)}</td>
                <td className="nowrap">{enforcementWindow(offender) ?? '-'}</td>
                <td className={s['detail']}>
                  {offender.reputation_reasons.join(', ') || 'No active reasons'}
                </td>
              </tr>
            ))}
            {!rows.length && (
              <tr>
                <td colSpan={5} className="empty-cell">
                  No IP reputation data yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function TopIps({ view }: { view: DashboardView }) {
  const manual = new Set(view.blocked_ips.filter((row) => row.manual_blocked).map((row) => row.ip));
  return (
    <section>
      <h2 className={s['subheading']}>Top IPs by alerts</h2>
      <ul className={s['bars']}>
        {view.analytics.top_ips.slice(0, 8).map((row) => (
          <li key={row.ip}>
            <div>
              <IpLink ip={row.ip} />
              <span className={s['ip-meta']}>
                <StateLabel
                  state={row.current_state}
                  label={
                    row.current_state === 'blocked'
                      ? blockedLabel({ manual_blocked: manual.has(row.ip) }, view.enforcement_mode)
                      : undefined
                  }
                />{' '}
                {row.alert_count}
              </span>
            </div>
          </li>
        ))}
        {!view.analytics.top_ips.length && <li className={s['empty']}>No data.</li>}
      </ul>
    </section>
  );
}

function ReputationPipeline({ counts }: { counts: DashboardView['state_counts'] }) {
  const rows = STATES.map(({ state, color }) => ({ state, color, count: counts[state] ?? 0 }));
  const total = rows.reduce((sum, row) => sum + row.count, 0);
  return (
    <section className={s['pipeline']} aria-labelledby="reputation-pipeline">
      <h2 id="reputation-pipeline" className={s['section-heading']}>
        Reputation Pipeline
      </h2>
      <SegmentedBar segments={rows} />
      <dl className={s['pipeline-labels']}>
        {rows.map(({ state, count }) => (
          <div key={state}>
            <StateLabel as="dt" state={state} />
            <dd>{count}</dd>
          </div>
        ))}
      </dl>
      <p className={s['detail']}>{total} IPs</p>
    </section>
  );
}

function AttackCategories({ rows }: { rows: DashboardStats['alert_type_counts'] }) {
  const top = rows.slice(0, 6);
  const max = Math.max(1, ...top.map((row) => row.count));
  return (
    <section>
      <h2 className={s['subheading']}>Top attack categories</h2>
      <ul className={s['bars']}>
        {top.map(({ type, count }) => (
          <li key={type}>
            <div>
              <span className={s['category']} title={type}>
                {humanize(type)}
              </span>
              <span>{count}</span>
            </div>
            <div className={s['bar']} aria-hidden="true">
              <span style={{ width: `${percentOf(count, max)}%` }} />
            </div>
          </li>
        ))}
        {!top.length && <li className={s['empty']}>No alerts in last 24h.</li>}
      </ul>
    </section>
  );
}

function LatestTransitions({ rows }: { rows: DashboardView['recent_transitions'] }) {
  return (
    <section>
      <div className={s['subheading']}>
        <h2>Latest reputation transitions</h2>
        <span className={s['detail']}>{rows.length} entries</span>
      </div>
      <p className={s['detail']}>Automatic and analyst-driven state changes</p>
      <div className="table-scroll">
        <table className={cx('data-table', s['ledger'])}>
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
            {rows.map((transition) => (
              <tr key={transition.id}>
                <td className={cx('nowrap', s['detail'])}>
                  {formatUtcTimestamp(transition.created_at)}
                </td>
                <td>
                  <IpLink ip={transition.ip} />
                </td>
                <td>
                  <span className="nowrap">
                    {transition.old_state} -&gt;{' '}
                    <StateLabel state={transition.new_state} label={transition.new_state} />
                  </span>
                  <div>
                    <span className={s['tag']}>{transition.manual_or_auto}</span>
                  </div>
                </td>
                <td className="nowrap">
                  {formatScore(transition.score_before)} -&gt; {formatScore(transition.score_after)}
                </td>
                <td className={s['detail']}>{humanize(transition.trigger_reason)}</td>
              </tr>
            ))}
            {!rows.length && (
              <tr>
                <td colSpan={5} className="empty-cell">
                  No reputation transitions recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export default function DashboardPage() {
  const [view, setView] = useState<DashboardView | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [mapPoints, setMapPoints] = useState<MapPoint[] | null>(null);
  const [mapFailed, setMapFailed] = useState(false);
  const { setDashboardIps } = useCommandPalette();

  useEffect(() => {
    document.title = 'Cappa Dashboard';
  }, []);

  useEffect(() => {
    const ips = [
      ...(view?.blocked_ips ?? []),
      ...(view?.top_offenders ?? []),
      ...(view?.analytics.top_ips ?? []),
      ...(view?.recent_transitions ?? []),
      ...(mapPoints ?? []),
    ];
    setDashboardIps([...new Set(ips.map(({ ip }) => ip))]);
    return () => setDashboardIps([]);
  }, [mapPoints, setDashboardIps, view]);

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
            {loadFailed && (
              <p className={s['detail']} role="status">
                Refresh failed — showing last loaded data
              </p>
            )}
            <div className={cx(s['band'], s['pulse-band'])}>
              <ThreatPulse rows={view.analytics.alerts_per_hour} />
              <div>
                <Verdict view={view} />
                <SeverityDistribution rows={view.analytics.severity_counts} />
              </div>
            </div>
            <div className={cx(s['band'], s['triage-band'])}>
              <div>
                <ActiveBlocks rows={view.blocked_ips} mode={view.enforcement_mode} />
                <TopOffenders rows={view.top_offenders} mode={view.enforcement_mode} />
              </div>
              <section>
                <div className={s['section-heading']}>
                  <h2>Attack map</h2>
                  <Link className="btn btn--sm" to="/alerts">
                    Open alerts
                  </Link>
                </div>
                <p className={s['detail']}>
                  Recent alerts mapped to approximate public IP locations
                </p>
                <AttackMap points={mapPoints} failed={mapFailed} />
                <TopIps view={view} />
              </section>
            </div>
            <div className={cx(s['band'], s['reputation-band'])}>
              <ReputationPipeline counts={view.state_counts} />
              <AttackCategories rows={view.analytics.alert_type_counts} />
              <LatestTransitions rows={view.recent_transitions} />
            </div>
          </>
        ) : loadFailed ? (
          <div className="notice" role="alert">
            Dashboard data is unavailable. Retrying every 15 seconds…
          </div>
        ) : (
          <p className={s['empty']} role="status">
            Loading dashboard…
          </p>
        )}
      </main>
    </>
  );
}
