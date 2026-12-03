const KEY = 'console-redirect';
const BLOCKED = ['/ui', '/ui/', '/ui/login', '/ui/forbidden'];

/** Returns `path` when it is a page of this console that is safe to open after login, else null. */
export function safeRedirect(path: string | null): string | null {
    if (!path || !path.startsWith('/ui/') || path.startsWith('//')) return null;
    const bare = path.split(/[?#]/)[0];
    return BLOCKED.includes(bare) ? null : path;
}

export function rememberRedirect(path: string): void {
    const safe = safeRedirect(path);
    if (!safe) return;
    try { sessionStorage.setItem(KEY, safe); } catch { /* storage unavailable: fall back to the default page */ }
}

export function takeRedirect(): string | null {
    try {
        const v = sessionStorage.getItem(KEY);
        sessionStorage.removeItem(KEY);
        return safeRedirect(v);
    } catch {
        return null;
    }
}
