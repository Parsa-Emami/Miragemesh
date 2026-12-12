import { useCallback, useEffect, useRef, useState } from 'react';
import { validateIncidentSnapshot, validateTriageResult } from '../lib/incidents.mjs';

type Source = { sensor_id: string; event_id: string; sequence: number; segment: string; record: number; digest: string };
type Replay = { source: Source; event: { observed_at: string; metadata: { path: string } } };
type Incident = { id: string; finding: { class: string; sensor_id: string; explanation: string }; events: Replay[]; history: { status: string; reason: string; triaged_at: string }[] };
type Retention = { segment: string; records: number; bytes: number; digest: string; before: string; expired_at: string; reason: string };
type Snapshot = { retained_events?: number; coverage: { retention_gaps?: Retention[]; complete: boolean; incomplete_segments: number; missing_ordinals: { after: number; before: number }[] }; unprojected_events: number; rate_limit: number; window_seconds: number; incidents: Incident[] };
type Pending = { id: string; key: string; status: string; reason: string };

const statusLabels = new Map([
  ['investigating', 'Investigating'], ['resolved', 'Resolved'], ['false_positive', 'False positive'],
]);

function matchPosition(item: Incident, query: string) {
  if (!query) return 0;
  const position = item.events.findIndex(({ source, event }) =>
    source.event_id.toLowerCase().includes(query) || event.metadata.path.toLowerCase().includes(query));
  if (position >= 0) return position;
  return item.id.toLowerCase().includes(query) || item.finding.sensor_id.toLowerCase().includes(query) ? 0 : -1;
}

function IncidentQueue({ incidents, selected, locked, onOpen }: {
  incidents: Incident[];
  selected?: string;
  locked: boolean;
  onOpen: (id: string, position: number) => void;
}) {
  const [search, setSearch] = useState('');
  const [finding, setFinding] = useState('');
  const [review, setReview] = useState('');
  const query = search.trim().toLowerCase();
  const statuses = new Map(statusLabels);
  // Keep an active custom status selectable after its last incident changes status.
  if (review.startsWith('status:')) {
    const status = review.slice('status:'.length);
    statuses.set(status, statusLabels.get(status) ?? status);
  }
  const results = incidents.flatMap(item => {
    const latest = item.history.at(-1)?.status;
    if (latest && !statuses.has(latest)) statuses.set(latest, latest);
    if (finding && item.finding.class !== finding) return [];
    if (review && review !== (latest ? 'status:' + latest : 'unreviewed')) return [];
    const position = matchPosition(item, query);
    return position < 0 ? [] : [{ item, position, latest }];
  });

  return <section className="panel incident-queue" aria-label="Incident review queue">
    <h2>Incidents</h2>
    {incidents.length === 0 ? <p>No incidents in the projected segments.</p> : <>
      <div className="filters" role="search" aria-label="Incident filters">
        <label>Search incidents
          <input type="search" placeholder="Path, sensor, event or incident ID" autoComplete="off" spellCheck={false}
            autoCapitalize="none"
            value={search} onChange={event => setSearch(event.target.value)}/>
        </label>
        <label>Finding type
          <select value={finding} onChange={event => setFinding(event.target.value)}>
            <option value="">All findings</option>
            <option value="attack_signal">Rate signal</option>
            <option value="interaction">Interaction</option>
          </select>
        </label>
        <label>Review status
          <select value={review} onChange={event => setReview(event.target.value)}>
            <option value="">All statuses</option>
            <option value="unreviewed">Unreviewed</option>
            {Array.from(statuses, ([value, label]) => <option key={value} value={'status:' + value}>{label}</option>)}
          </select>
        </label>
      </div>
      <div className="queue-summary">
        <div role="status" className="muted">
          <span>{results.length} of {incidents.length} {incidents.length === 1 ? 'incident' : 'incidents'}</span>
          {selected && !results.some(({ item }) => item.id === selected) && <span>The open replay is outside these results.</span>}
        </div>
        <button disabled={!search && !finding && !review} onClick={() => {
          setSearch(''); setFinding(''); setReview('');
        }}>Clear filters</button>
      </div>
      {results.length === 0 ? <p>No incidents match these filters.</p> :
        <div className="sensor-table-wrap" tabIndex={0} role="region" aria-label="Incident table">
          <table className="sensor-table">
            <thead><tr>
              <th scope="col">Finding / sensor</th><th scope="col">Request path / event</th>
              <th scope="col">Triage status</th><th scope="col">Replay</th>
            </tr></thead>
            <tbody>{results.map(({ item, position, latest }, index) => {
              const { source, event } = item.events[position];
              return <tr key={item.id} aria-selected={item.id === selected}>
                <th scope="row">{item.finding.class === 'attack_signal' ? 'Rate signal' : 'Interaction'}
                  <code className="muted">{item.finding.sensor_id}</code>
                </th>
                <td className="queue-source" id={`queue-source-${index}`}>
                  <code>{event.metadata.path}</code>
                  <span className="muted">{source.event_id} · Event {position + 1} of {item.events.length}</span>
                </td>
                <td>{latest ? statuses.get(latest) : 'Unreviewed'}</td>
                <td><button aria-label={`Open incident ${index + 1}`} aria-describedby={`queue-source-${index}`} disabled={locked}
                  onClick={() => onOpen(item.id, position)}>Open replay</button></td>
              </tr>;
            })}</tbody>
          </table>
        </div>}
    </>}
  </section>;
}

export default function Incidents() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [selected, setSelected] = useState('');
  const [position, setPosition] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [updated, setUpdated] = useState('');
  const [status, setStatus] = useState('investigating');
  const [reason, setReason] = useState('');
  const [pending, setPending] = useState<Pending | null>(null);
  const [saving, setSaving] = useState(false);
  const [writeError, setWriteError] = useState('');
  const [message, setMessage] = useState('');
  const read = useRef<AbortController | null>(null);
  const write = useRef<AbortController | null>(null);
  const inFlight = useRef(false);
  const detail = useRef<HTMLElement | null>(null);

  const refresh = useCallback(async () => {
    read.current?.abort();
    const controller = new AbortController();
    read.current = controller;
    setLoading(true);
    try {
      const response = await fetch('/api/v1/incidents', { cache: 'no-store', credentials: 'omit', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(3000)]) });
      if (!response.ok) throw new Error('Incidents are unavailable. Check the local engine, segment store and explicit incident policy.');
      let value: Snapshot;
      try { value = validateIncidentSnapshot(await response.json()) as Snapshot; }
      catch { throw new Error('Incident response is invalid. No new snapshot was accepted.'); }
      if (!controller.signal.aborted) {
        setSnapshot(value);
        setUpdated(new Date().toISOString());
        setError('');
        // A refresh must never attach a draft or pending retry to another incident.
        setSelected(current => current || value.incidents[0]?.id || '');
      }
    } catch (cause) {
      if (!controller.signal.aborted) setError(cause instanceof Error && cause.name === 'Error' ? cause.message : 'Incident request was interrupted or timed out. Retry the read.');
    } finally { if (!controller.signal.aborted) setLoading(false); }
  }, []);

  useEffect(() => { void refresh(); return () => { read.current?.abort(); write.current?.abort(); }; }, [refresh]);
  const incident = snapshot?.incidents.find(item => item.id === selected);
  const replay = incident?.events[Math.min(position, incident.events.length - 1)];

  function choose(id: string, position: number) {
    if (id !== selected) {
      setSelected(id); setStatus('investigating'); setReason(''); setWriteError(''); setMessage('');
    }
    setPosition(position);
    requestAnimationFrame(() => detail.current?.focus());
  }

  async function triage() {
    if (!incident || inFlight.current || !pending && (!reason.trim() || Array.from(reason).length > 4096)) return;
    const operation = pending ?? { id: incident.id, key: crypto.randomUUID(), status, reason };
    const controller = new AbortController();
    write.current = controller;
    inFlight.current = true;
    setPending(operation); setSaving(true); setWriteError(''); setMessage('');
    try {
      const response = await fetch(`/api/v1/incidents/${operation.id}/triage`, { method: 'POST', cache: 'no-store', credentials: 'omit', headers: { 'Content-Type': 'application/json', 'Idempotency-Key': operation.key }, body: JSON.stringify({ status: operation.status, reason: operation.reason }), signal: AbortSignal.any([controller.signal, AbortSignal.timeout(4000)]) });
      if ([403, 404, 409, 413, 415, 422].includes(response.status)) {
        setPending(null);
        throw new Error(response.status === 409 ? 'The idempotency key conflicts with an earlier request. Refresh the history before submitting again.' : response.status === 422 || response.status === 413 ? 'Triage was rejected. Check the status, reason and storage byte limit.' : 'Triage was rejected. Refresh the incident and check local access.');
      }
      if (response.status !== 202) throw new Error('Save outcome is unknown. Retry the same triage to recover its durable result.');
      try { validateTriageResult(await response.json(), operation.id); }
      catch { throw new Error('Save response is invalid. Retry the same triage to recover its durable result.'); }
      if (controller.signal.aborted) return;
      setPending(null); setReason(''); setMessage('Triage saved to local durable history.');
      await refresh();
    } catch (cause) {
      if (!controller.signal.aborted) setWriteError(cause instanceof Error && cause.name === 'Error' ? cause.message : 'Save was interrupted. Its outcome is unknown. Retry the same triage.');
    } finally { inFlight.current = false; if (!controller.signal.aborted) setSaving(false); }
  }

  return <section aria-label="Incident workspace" className="incident-workspace">
    <div className="incident-toolbar"><p className="muted">{updated ? <>Last updated: <time dateTime={updated}>{updated}</time>{error ? ' · Stale snapshot' : ''}</> : 'Local immutable event segments'}</p><button onClick={() => void refresh()} disabled={loading}>{loading ? 'Loading incidents…' : 'Refresh incidents'}</button></div>
    {error && <p role="alert" className="error">{snapshot ? 'Displayed incident data is stale. ' : ''}{error}</p>}
    {!snapshot && loading && <p role="status">Loading local incident replay…</p>}
    {snapshot && <>
      <section className="panel" aria-label="Evidence coverage"><h2>Evidence coverage</h2><p>{snapshot.coverage.complete ? 'Available segment coverage is complete.' : 'Evidence coverage is incomplete. Missing evidence does not prove that an event never occurred.'}</p><p className="muted">{snapshot.retained_events ?? 0} deliberately expired event sources · {snapshot.unprojected_events} unprojected events · {snapshot.coverage.incomplete_segments} incomplete segments · {snapshot.coverage.missing_ordinals.length} missing ordinal ranges</p>{snapshot.coverage.missing_ordinals.map(gap => <p key={gap.after}>Missing ordinals strictly between {gap.after} and {gap.before}.</p>)}{snapshot.coverage.retention_gaps && snapshot.coverage.retention_gaps.length > 0 && <details><summary>Retention audit ({snapshot.coverage.retention_gaps.length} segments)</summary><ol className="triage-history">{snapshot.coverage.retention_gaps.map(gap => <li key={gap.segment}><code>{gap.segment}</code><p>{gap.records} records · {gap.bytes} bytes</p><p>Observed before <time dateTime={gap.before}>{gap.before}</time></p><p>Expired at <time dateTime={gap.expired_at}>{gap.expired_at}</time></p><p>{gap.reason}</p><p>Segment SHA-256: <code>{gap.digest}</code></p></li>)}</ol></details>}<p className="muted">Rate policy: {snapshot.rate_limit} requests within {snapshot.window_seconds} seconds. Signals require review. Spool loss findings are shown on Sensors.</p></section>
      <IncidentQueue incidents={snapshot.incidents} selected={incident?.id} locked={pending !== null} onOpen={choose}/>
      {selected && !incident && <p role="alert" className="error">
        The open incident is no longer in this snapshot. {pending
          ? 'Refresh to recover the original incident before retrying triage.'
          : 'Refresh to look for it again or open another replay.'}
      </p>}
      {incident && replay && <section className="panel incident-detail" ref={detail} tabIndex={-1} aria-label="Selected incident"><div className="eyebrow">{incident.finding.class === 'attack_signal' ? 'Rate signal for review' : 'Observed interaction'}</div><h2>Replay and source trace</h2><p>{incident.finding.explanation}</p><p className="muted incident-id">Incident: <code>{incident.id}</code></p>
        <div className="incident-toolbar"><h3>Event {Math.min(position + 1, incident.events.length)} of {incident.events.length}</h3><div className="replay-controls"><button disabled={position === 0} onClick={() => setPosition(value => value - 1)}>Previous event</button><button disabled={position >= incident.events.length - 1} onClick={() => setPosition(value => value + 1)}>Next event</button></div></div>
        <dl className="source-trace"><dt>Sensor</dt><dd><code>{replay.source.sensor_id}</code></dd><dt>Event</dt><dd><code>{replay.source.event_id}</code> · sequence {replay.source.sequence}</dd><dt>Observed</dt><dd><time dateTime={replay.event.observed_at}>{replay.event.observed_at}</time></dd><dt>Request path</dt><dd><code data-testid="event-path">{replay.event.metadata.path}</code></dd><dt>Source segment</dt><dd><code>{replay.source.segment}</code> · record {replay.source.record}</dd><dt>Exact payload SHA-256</dt><dd><code>{replay.source.digest}</code></dd></dl>
        <div className="sensor-table-wrap" tabIndex={0} role="region" aria-label="Source event table"><table className="sensor-table"><thead><tr><th scope="col">Event</th><th scope="col">Time</th><th scope="col">Segment / record</th><th scope="col">Select</th></tr></thead><tbody>{incident.events.map((event, index) => <tr key={event.source.event_id}><th scope="row">{event.source.event_id}</th><td>{event.event.observed_at}</td><td><code>{event.source.segment}</code> / {event.source.record}</td><td><button onClick={() => setPosition(index)} aria-label={`Replay event ${index + 1}`}>Replay</button></td></tr>)}</tbody></table></div>
        <form className="triage-form" onSubmit={event => { event.preventDefault(); void triage(); }}><h3>Record triage</h3><label>Status<select aria-label="Triage status" value={pending?.status ?? status} disabled={pending !== null} onChange={event => setStatus(event.target.value)}>{Array.from(statusLabels, ([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label><label>Reason<textarea aria-label="Triage reason" value={pending?.reason ?? reason} required maxLength={4096} disabled={pending !== null} onChange={event => setReason(event.target.value)}/></label><p className="muted">Status and reason append to history. Source event bytes remain immutable.</p><button disabled={saving || !!error || !pending && !reason.trim()} type="submit">{saving ? 'Saving triage…' : pending ? 'Retry same triage' : 'Save triage'}</button></form>
        {writeError && <p className="error" role="alert">{writeError}</p>}{message && <p role="status">{message}</p>}
        <section aria-label="Triage history"><h3>Triage history</h3>{incident.history.length === 0 ? <p>No triage history yet.</p> : <ol className="triage-history">{incident.history.map((entry, index) => <li key={index}><strong>{entry.status}</strong><p>{entry.reason}</p><time dateTime={entry.triaged_at}>{entry.triaged_at}</time></li>)}</ol>}</section>
      </section>}
    </>}
  </section>;
}
