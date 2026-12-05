import { Admission } from '@/api';

// Postgres text timestamps: "2026-11-22 08:50:12.707502+00".
// Schema default of peer.last_online; hbbs never writes it, so it means "never sent a heartbeat".
const NEVER_ONLINE = '2011-11-16 11:55:19';

export function toTime(value?: string | null): number {
    return value && value !== NEVER_ONLINE ? Date.parse(value.replace(' ', 'T').replace(/([+-]\d\d)$/, '$1:00')) : NaN;
}

/** A heartbeat in the last minute (devices send one every 15 s); the server's `online` filter uses the same rule. */
export function isOnline(lastOnline?: string | null): boolean {
    const t = toTime(lastOnline);
    return !Number.isNaN(t) && Date.now() - t < 60_000;
}

export function shortTime(value?: string | null): string {
    const t = toTime(value);
    if (Number.isNaN(t)) return value && value !== NEVER_ONLINE ? value : '—';
    return new Date(t).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/** "now", "5 min ago", "3 h ago", "12 d ago"; "—" for no time. */
export function ago(value?: string | null): string {
    const t = toTime(value);
    if (Number.isNaN(t)) return '—';
    const s = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (s < 60) return 'now';
    const m = Math.round(s / 60);
    if (m < 60) return `${m} min ago`;
    const h = Math.round(m / 60);
    if (h < 48) return `${h} h ago`;
    return `${Math.round(h / 24)} d ago`;
}

export const admissionTone: Record<string, 'ok' | 'warn' | 'danger'> = {
    [Admission.Admitted]: 'ok',
    [Admission.Pending]: 'warn',
    [Admission.Rejected]: 'danger',
};
