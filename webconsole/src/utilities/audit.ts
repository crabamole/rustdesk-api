import type { AuditFileLog } from '@/api';

/*!
Labels for audit log codes (audit-api-spec §3.2, §5, §6) and login outcomes.
*/

export const CONN_TYPES: Record<number, string> = {
    0: 'Remote desktop', 1: 'File transfer', 2: 'Port forward', 3: 'View camera', 4: 'Terminal',
};

export function connTypeLabel(t?: number): string {
    return t === undefined || t === null ? 'Not logged in' : CONN_TYPES[t] ?? `Unknown (${t})`;
}

const PRIMARY_AUTH: Record<number, string> = { 1: 'Click to accept', 2: 'One-time password', 3: 'Permanent password', 4: 'Switch sides', 5: 'Same user' };
const TWO_FACTOR: Record<number, string> = { 1: '2FA code', 2: 'Trusted device' };

export function authLabel(primary?: number, twoFactor?: number): string {
    const parts = [primary ? PRIMARY_AUTH[primary] ?? `Unknown (${primary})` : '', twoFactor ? TWO_FACTOR[twoFactor] ?? `Unknown (${twoFactor})` : ''];
    return parts.filter(Boolean).join(' + ');
}

const CONSOLE_AREAS: Record<number, string> = { 0: 'Group', 1: 'User', 2: 'Device', 3: 'Address book', 4: 'Policy', 5: 'Audit' };
const CONSOLE_ACTIONS: Record<number, string> = {
    1: 'Add group', 2: 'Add user', 4: 'Delete groups', 5: 'Disconnect', 6: 'Enable users', 7: 'Disable users',
    8: 'Enable devices', 9: 'Disable devices',
    10: 'Update group', 11: 'Update user', 13: 'Delete user', 15: 'Add address book', 16: 'Delete address book',
    17: 'Rename address book', 20: 'Add address book permission', 21: 'Delete address book permission',
    23: 'Promote admin', 24: 'Demote admin', 25: 'Update policy', 26: 'Re-push policy', 27: 'Reset device key', 28: 'Device key changed',
    29: 'Admit device', 30: 'Reject device', 31: 'Set device pending', 32: 'Update audit retention',
    33: 'Update audit export', 34: 'Start audit export', 35: 'Stop audit export', 36: 'Move audit export position', 37: 'Send audit export test',
};

export function consoleAreaLabel(typ: number): string {
    return CONSOLE_AREAS[typ] ?? `Unknown (${typ})`;
}

export function consoleActionLabel(iop: number): string {
    return CONSOLE_ACTIONS[iop] ?? `Unknown (${iop})`;
}

/** A user reference `{guid, name, email}` as "name <email>". */
function userRef(u: any): string {
    if (!u || typeof u !== 'object' || !('guid' in u)) return JSON.stringify(u);
    return u.email ? `${u.name ?? u.guid} <${u.email}>` : (u.name ?? u.guid);
}

/** `info` as `key: value` pairs; user references by name; other objects and lists as compact JSON. */
export function consoleDetails(info: any): string {
    if (!info || typeof info !== 'object') return info == null ? '' : String(info);
    return Object.entries(info).map(([k, v]) => {
        if (k === 'users' && Array.isArray(v)) return `${k}: ${v.map(userRef).join(', ')}`;
        if (k === 'user' && v && typeof v === 'object') return `${k}: ${userRef(v)}`;
        return `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`;
    }).join(', ');
}

const ALARMS: Record<number, string> = {
    0: 'Access outside the IP whitelist', 1: 'Over 30 consecutive access attempts', 2: 'Multiple access attempts within one minute',
    6: 'Too many attempts from an IPv6 prefix', 7: 'Terminal login backoff', 8: 'Terminal login busy',
    9: 'Session scope violation', 10: 'Access outside the ID whitelist',
};

export function alarmLabel(t: number): string {
    return ALARMS[t] ?? `Unknown (${t})`;
}

export function machineLabel(hostname?: string | null, os?: string | null, loginIp?: string | null): string {
    if (!hostname) return '';
    const machine = os ? `${hostname} (${os})` : hostname;
    return loginIp ? `${machine}, logged in from ${loginIp}` : machine;
}

export const LOGIN_OUTCOMES: Record<string, string> = {
    ok: 'Signed in', idp_denied: 'Denied at the identity provider', idp_error: 'Identity provider error',
    inactive: 'Account not activated', refused: 'Refused',
};

export function loginOutcomeLabel(o: string): string {
    return LOGIN_OUTCOMES[o] ?? o;
}

const LOGIN_CLIENTS: Record<string, string> = { native: 'Native client', web: 'Web client', console: 'Console' };

export function loginClientLabel(c: string): string {
    return LOGIN_CLIENTS[c] ?? c;
}

export function fileDirectionLabel(t: number): string {
    return t === 1 ? 'Upload to device' : 'Download from device';
}

export function clipboardDirectionLabel(t: number): string {
    return t === 1 ? 'Viewer → device' : 'Device → viewer';
}

export function formatTime(unixSeconds?: number): string {
    return unixSeconds ? new Date(unixSeconds * 1000).toLocaleString() : '';
}

/** audits.py convention: plain text becomes a contains-match. */
export function likePattern(text: string): string | undefined {
    const t = text.trim();
    return t === '' ? undefined : t.includes('%') ? t : `%${t}%`;
}

export type Tone = 'ok' | 'warn' | 'idle';

/** Status of a connection row; a device without heartbeat for 60 s cannot close its connections. */
export function connStatus(row: { active: boolean; disconnect_requested: boolean; device_online?: boolean; device_last_online?: number }): { text: string; tone: Tone } {
    if (!row.active) return { text: 'Ended', tone: 'idle' };
    if (row.disconnect_requested) return { text: 'Disconnecting…', tone: 'warn' };
    if (row.device_online === false) {
        const since = row.device_last_online ? ` since ${formatTime(row.device_last_online)}` : '';
        return { text: `Active · device offline${since}`, tone: 'warn' };
    }
    return { text: 'Active', tone: 'ok' };
}

/** `files` is `[name, size][]` (audit-api-spec.md §5); show the count and first names. */
export function fileCountLabel(row: AuditFileLog): string {
    const pairs: [string, number][] = Array.isArray(row.files) ? row.files : [];
    const names = pairs.map(([name]) => name);
    if (names.length === 0) return row.num ? String(row.num) : '';
    const shown = names.slice(0, 3).join(', ');
    const count = row.num ?? names.length;
    return count > names.length ? `${count}: ${shown}, …` : `${count}: ${shown}`;
}

/** A `datetime-local` value, read in the browser's time zone, as Unix seconds. */
export function toSeconds(local: string): number | undefined {
    if (!local) return undefined;
    const t = new Date(local).getTime();
    return Number.isNaN(t) ? undefined : Math.floor(t / 1000);
}

/** Unix seconds as a `datetime-local` value in the browser's time zone. */
export function toLocalInput(seconds?: number): string {
    if (seconds === undefined) return '';
    const d = new Date(seconds * 1000);
    const p = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
