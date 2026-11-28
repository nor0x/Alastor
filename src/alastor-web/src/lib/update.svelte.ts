import { api, type UpdateStatus } from './api';

// The newest release the server has seen on GitHub, for the sidebar notice. The server checks twice a day; dismissing
// hides one release in this browser, and the next release shows again.

const dismissedKey = 'alastor.update.dismissed';

function readDismissed(): string | null {
  try { return localStorage.getItem(dismissedKey); } catch { return null; }
}

export const update = $state<{ status: UpdateStatus | null; dismissed: string | null }>({ status: null, dismissed: readDismissed() });

/** An available release the user hasn't dismissed. */
export function pendingUpdate(): UpdateStatus | null {
  const s = update.status;
  return s?.available && s.latest && s.url && s.latest !== update.dismissed ? s : null;
}

/** Release versions compared like the server does: numbers first, a prerelease below its release. "dev" never compares. */
export function isNewer(current: string, candidate: string): boolean {
  const parse = (v: string) => {
    const m = /^v?(\d+)\.(\d+)(?:\.(\d+))?/i.exec(v.trim());
    return m ? [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)] : null;
  };
  const a = parse(current), b = parse(candidate);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return b[i] > a[i];
  return current.includes('-') && !candidate.includes('-');
}

/** The version an agent would update to, when it's older than what the server ships. */
export function agentUpdateFor(agentVersion: string): string | null {
  const target = update.status?.agentTarget;
  return target && isNewer(agentVersion, target) ? target : null;
}

export async function refreshUpdate() {
  update.status = await api<UpdateStatus>('/api/about/update').catch(() => update.status);
}

export function dismissUpdate() {
  const tag = update.status?.latest;
  if (!tag) return;
  update.dismissed = tag;
  try { localStorage.setItem(dismissedKey, tag); } catch { /* storage blocked: hidden until reload */ }
}

let wired = false;
export function wireUpdate() {
  if (wired) return;
  wired = true;
  setInterval(() => void refreshUpdate(), 3_600_000);
}
