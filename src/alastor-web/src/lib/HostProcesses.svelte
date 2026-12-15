<script lang="ts">
  import { untrack } from 'svelte';
  import { api, errorText, type Command, type ProcessInfo, type ProcessSampleResult } from './api';
  import { bytes } from './format';
  import { on } from './live.svelte';
  import Icon from './ui/Icon.svelte';
  import Sparkline from './ui/Sparkline.svelte';
  import Time from './ui/Time.svelte';

  let { hostId, hostName, isOnline }: { hostId: string; hostName: string; isOnline: boolean } = $props();

  const durations = [5, 10, 30];
  let seconds = $state(5);
  let result = $state<ProcessSampleResult | null>(null);
  let loaded = $state(false);
  let phase = $state<'idle' | 'recording' | 'failed'>('idle');
  let failure = $state('');
  let commandId = $state('');
  let started = $state(0);
  let wanted = $state(5);
  let now = $state(Date.now());

  type SortKey = 'cpu' | 'memory' | 'read' | 'write' | 'pid' | 'user' | 'name';
  let sortKey = $state<SortKey>('cpu');
  let sortDesc = $state(true);

  async function loadLatest() {
    try {
      result = (await api<ProcessSampleResult | undefined>(`/api/hosts/${hostId}/processes/latest`)) ?? null;
    } catch (e) {
      failure = errorText(e);
      phase = 'failed';
    } finally {
      loaded = true;
    }
  }

  $effect(() => {
    void hostId;
    untrack(() => {
      result = null;
      loaded = false;
      phase = 'idle';
      loadLatest();
    });
  });

  // While recording: the live channel says when the agent answered; a slow poll covers a dropped connection.
  $effect(() => {
    if (phase !== 'recording' || !commandId) return;
    const id = commandId;
    const limit = (wanted + 60) * 1000;
    let cancelled = false;

    async function fetchResult() {
      try {
        const r = await api<ProcessSampleResult>(`/api/hosts/${hostId}/processes/${id}`);
        if (cancelled || id !== commandId) return;
        if (r.status === 'Pending' || r.status === 'Delivered') {
          if (Date.now() - started > limit) { phase = 'failed'; failure = `${hostName} didn't answer in time. Is the agent running?`; }
          return;
        }
        if (r.status === 'Succeeded' && r.sample) { result = r; phase = 'idle'; }
        else {
          phase = 'failed';
          failure = r.message?.startsWith('Unknown command')
            ? `The agent on ${hostName} is too old to record processes. Update it first.`
            : (r.message ?? 'The agent returned no recording.');
        }
      } catch (e) {
        if (!cancelled) { phase = 'failed'; failure = errorText(e); }
      }
    }

    const off = on('commandUpdated', (c: Command) => { if (c.id === id) fetchResult(); });
    const poll = setInterval(() => { if (Date.now() - started > wanted * 1000) fetchResult(); }, 3000);
    const tick = setInterval(() => (now = Date.now()), 250);
    return () => { cancelled = true; off(); clearInterval(poll); clearInterval(tick); };
  });

  async function record() {
    failure = '';
    wanted = seconds;
    started = Date.now();
    now = started;
    commandId = '';
    phase = 'recording';
    try {
      const c = await api<Command>(`/api/hosts/${hostId}/processes/sample`, { method: 'POST', body: JSON.stringify({ seconds }) });
      commandId = c.id;
    } catch (e) {
      phase = 'failed';
      failure = errorText(e);
    }
  }

  const elapsed = $derived(phase === 'recording' ? Math.max(0, (now - started) / 1000) : 0);
  const progress = $derived(Math.min(1, elapsed / wanted));
  const sample = $derived(result?.sample ?? null);
  const avgCpu = $derived(sample && sample.cpuSeries.length ? sample.cpuSeries.reduce((a, b) => a + b, 0) / sample.cpuSeries.length : null);
  const peakCpu = $derived(sample && sample.cpuSeries.length ? Math.max(...sample.cpuSeries) : null);
  const top = $derived(sample?.processes[0] ?? null);

  const sortValue: Record<SortKey, (p: ProcessInfo) => number | string> = {
    cpu: (p) => p.cpuPercent * 1000 + p.cpuPeakPercent,
    memory: (p) => p.rssBytes,
    read: (p) => p.readBytesPerSec,
    write: (p) => p.writeBytesPerSec,
    pid: (p) => p.pid,
    user: (p) => p.user.toLowerCase(),
    name: (p) => p.name.toLowerCase(),
  };
  const rows = $derived.by(() => {
    const get = sortValue[sortKey];
    const dir = sortDesc ? -1 : 1;
    return [...(sample?.processes ?? [])].sort((a, b) => {
      const x = get(a), y = get(b);
      return (x < y ? -1 : x > y ? 1 : 0) * dir || b.cpuPercent - a.cpuPercent;
    });
  });

  function sortBy(key: SortKey) {
    if (sortKey === key) sortDesc = !sortDesc;
    else { sortKey = key; sortDesc = !['pid', 'user', 'name'].includes(key); }
  }
  const ariaSort = (key: SortKey) => (sortKey === key ? (sortDesc ? 'descending' : 'ascending') : 'none');

  const pct = (v: number) => (v >= 10 ? v.toFixed(0) : v.toFixed(1));
  const rate = (v: number) => (v > 0 ? `${bytes(v)}/s` : '–');
  const cpuTone = (v: number) => (v >= 90 ? 'bad' : v >= 50 ? 'warn' : '');
  const states: Record<string, string> = { R: 'running', S: 'sleeping', D: 'waiting on I/O', Z: 'zombie', T: 'stopped', t: 'traced', I: 'idle', X: 'dead' };
</script>

{#snippet sortHead(key: SortKey, label: string, cls = '')}
  <th class={cls} aria-sort={ariaSort(key)}>
    <button class="sort" class:on={sortKey === key} onclick={() => sortBy(key)}>
      {label}{#if sortKey === key}<span aria-hidden="true">{sortDesc ? ' ↓' : ' ↑'}</span>{/if}
    </button>
  </th>
{/snippet}

<div class="stack">
  <section class="card summary">
    <div class="lead">
      <span class="figure-label" title="Whole-host CPU, averaged over the recording">Host CPU</span>
      <span class="figure-value">{#if avgCpu !== null}{pct(avgCpu)}%{:else}<span class="nil" aria-label="unknown"></span>{/if}</span>
      {#if sample && sample.cpuSeries.length >= 2}<Sparkline values={sample.cpuSeries} label="Host CPU per second" />{/if}
    </div>
    <div class="counts">
      {#if sample}
        {#if peakCpu !== null}<span class="pair"><strong class="n">{pct(peakCpu)}%</strong> peak second</span>{/if}
        <span class="pair"><strong class="n">{sample.processCount}</strong> processes</span>
        <span class="pair"><strong class="n">{sample.cpuCount}</strong> core{sample.cpuCount === 1 ? '' : 's'}</span>
        <span class="pair"><strong class="n">{bytes(sample.memoryTotalBytes)}</strong> memory</span>
        {#if top && top.cpuPercent >= 1}<span class="pair">busiest <code title={top.command}>{top.name}</code> at {pct(top.cpuPercent)}%</span>{/if}
      {:else if loaded && phase !== 'recording'}
        <span>Record what's running on {hostName} for a few seconds, like <code>top</code>. Nothing is recorded until you ask.</span>
      {/if}
    </div>
    <div class="meta">
      <span class="meta-facts">
        {#if result?.sample}<span>Recorded <Time iso={result.createdAt} /> for {result.sample.durationSeconds.toFixed(0)} s</span>{:else if loaded}<span>No recording yet</span>{/if}
        {#if !isOnline}<span>{hostName} is offline</span>{/if}
      </span>
      <span class="keys">
        <span class="seg" role="group" aria-label="Recording length">
          {#each durations as d (d)}
            <button class:on={seconds === d} aria-pressed={seconds === d} disabled={phase === 'recording'} onclick={() => (seconds = d)}>{d} s</button>
          {/each}
        </span>
        <button class="btn small primary" onclick={record} disabled={!isOnline || phase === 'recording'}
          title={isOnline ? undefined : 'The host is offline'}>
          {phase === 'recording' ? 'Recording…' : sample ? 'Record again' : 'Record'}
        </button>
      </span>
    </div>
  </section>

  {#if phase === 'recording'}
    <div class="banner info recording" aria-live="polite">
      <span class="spinner" aria-hidden="true"></span>
      <div class="rec-body">
        <p>{progress < 1 ? `Recording ${hostName} for ${wanted} s…` : `Waiting for ${hostName} to send the recording…`}</p>
        <div class="bar" role="progressbar" aria-valuemin={0} aria-valuemax={wanted} aria-valuenow={Math.round(Math.min(elapsed, wanted))}>
          <span style="width: {(progress * 100).toFixed(1)}%"></span>
        </div>
      </div>
    </div>
  {:else if phase === 'failed'}
    <div class="banner warn" role="alert"><Icon name="alert" /><p>{failure}</p></div>
  {/if}

  {#if sample}
    <section class="card" aria-labelledby="procs-h">
      <header>
        <h2 id="procs-h">Top processes</h2>
        <span class="hint">average over the recording · 100% CPU = one core{sample.processes.length < sample.processCount ? ` · busiest ${sample.processes.length} of ${sample.processCount}` : ''}</span>
      </header>
      <div class="table-wrap">
        <table class="table procs">
          <thead>
            <tr>
              {@render sortHead('pid', 'PID', 'hide-sm')}
              {@render sortHead('user', 'User', 'hide-sm')}
              {@render sortHead('name', 'Process')}
              {@render sortHead('cpu', 'CPU', 'num')}
              {@render sortHead('memory', 'Memory', 'num')}
              {#if sample.ioAvailable}
                {@render sortHead('read', 'Read', 'num hide-sm')}
                {@render sortHead('write', 'Write', 'num hide-sm')}
              {/if}
            </tr>
          </thead>
          <tbody>
            {#each rows as p (p.pid)}
              <tr>
                <td class="num mono small muted hide-sm">{p.pid}</td>
                <td class="small hide-sm user">{p.user}</td>
                <td class="proc">
                  <div class="proc-name">
                    <strong>{p.name}</strong>
                    {#if p.state !== 'S' && p.state !== 'I'}<span class="pill {p.state === 'Z' || p.state === 'D' ? 'warn' : 'muted'}" title={states[p.state] ?? p.state}>{states[p.state] ?? p.state}</span>{/if}
                    {#if p.threads > 1}<span class="muted small">{p.threads} threads</span>{/if}
                  </div>
                  <div class="cmdline mono small muted" title={p.command}>{p.command}</div>
                </td>
                <td class="num">
                  <span class="figure {cpuTone(p.cpuPercent)}">{pct(p.cpuPercent)}%</span>
                  {#if p.cpuPeakPercent - p.cpuPercent >= 1}<div class="muted small" title="Busiest second">peak {pct(p.cpuPeakPercent)}%</div>{/if}
                </td>
                <td class="num">
                  <span class="figure">{bytes(p.rssBytes)}</span>
                  <div class="muted small">{pct(p.memoryPercent)}%</div>
                </td>
                {#if sample.ioAvailable}
                  <td class="num small hide-sm">{rate(p.readBytesPerSec)}</td>
                  <td class="num small hide-sm">{rate(p.writeBytesPerSec)}</td>
                {/if}
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}
</div>

<style>
  /* The summary ledger, as on the other host tabs: lead figure | counts | when + keys. */
  .summary { display: grid; grid-template-columns: minmax(200px, max-content) minmax(0, 1fr) minmax(0, max-content); overflow: hidden; }
  .summary > * { display: flex; flex-direction: column; justify-content: center; gap: var(--space-2xs); min-width: 0; padding: var(--space-md); }
  .summary > * + * { box-shadow: inset 1px 0 0 var(--border); }
  .lead .figure-value { display: inline-flex; align-items: baseline; }
  .lead .figure-value .nil { width: 24px; height: 2px; align-self: center; }
  .counts { flex-direction: row; flex-wrap: wrap; align-items: center; align-content: center; justify-content: flex-start; gap: var(--space-xs) var(--space-lg); color: var(--muted); }
  .pair { display: inline-flex; align-items: baseline; gap: var(--space-2xs); color: var(--muted); }
  .pair .n { font-family: var(--font-display); font-weight: 600; font-size: var(--text-lg); line-height: 1; color: var(--text-strong); font-variant-numeric: tabular-nums; }
  .pair code, .counts code { font-size: var(--text-code); }
  .meta { align-items: flex-end; text-align: right; }
  .meta-facts { display: flex; flex-direction: column; align-items: inherit; gap: var(--space-3xs); font-size: var(--text-sm); color: var(--muted); }
  .keys { display: flex; flex-wrap: wrap; align-items: center; justify-content: flex-end; gap: var(--space-xs); margin-top: var(--space-2xs); }
  @media (max-width: 760px) {
    .summary { grid-template-columns: minmax(0, 1fr); }
    .summary > * + * { box-shadow: inset 0 1px 0 var(--border); }
    .meta { align-items: flex-start; text-align: left; }
    .keys { justify-content: flex-start; }
  }

  .recording { align-items: flex-start; }
  .rec-body { display: flex; flex-direction: column; gap: var(--space-xs); flex: 1; min-width: 0; }
  .rec-body p { margin: 0; }
  .bar { height: 4px; border-radius: 2px; background: var(--color-rule-2); overflow: hidden; }
  .bar span { display: block; height: 100%; background: var(--color-accent); transition: width 0.25s linear; }
  .spinner { display: inline-block; flex: none; width: 12px; height: 12px; margin-top: 4px; border: 2px solid var(--color-rule-2); border-top-color: var(--color-accent); border-radius: 50%; animation: spin 0.8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .spinner { animation: none; } .bar span { transition: none; } }

  .procs th { white-space: nowrap; }
  .sort { all: unset; cursor: pointer; font: inherit; color: inherit; }
  .sort:hover, .sort.on { color: var(--text-strong); }
  .sort:focus-visible { outline: 2px solid var(--color-accent); outline-offset: 2px; border-radius: 2px; }
  /* The process column takes what the numbers leave and cuts long command lines short (full text on hover). */
  .proc { width: 100%; max-width: 0; min-width: 160px; }
  .proc-name { display: flex; flex-wrap: wrap; align-items: baseline; gap: var(--space-xs); }
  .cmdline { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .procs td.num, .procs td.user { white-space: nowrap; }
  .figure { font-variant-numeric: tabular-nums; font-weight: 600; color: var(--text-strong); }
  .figure.warn { color: var(--warn); }
  .figure.bad { color: var(--bad); }
</style>
