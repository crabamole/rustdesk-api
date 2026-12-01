<template>
    <section class="bg-white dark:bg-dark mb-6" data-testid="export">
        <div class="container mx-auto px-4">
            <h2 class="mb-2 text-lg font-semibold">Export</h2>
            <p v-if="loadError" class="mb-2 text-sm text-red-600" data-testid="export-error">Cannot load the export: {{ loadError }}</p>
            <template v-if="info">
                <p class="text-sm" data-testid="export-endpoint">
                    Endpoint: {{ info.endpoint ? `${info.endpoint} (from the chart)` : 'not configured' }}
                    <button v-if="info.endpoint" @click="sendTest" :disabled="busy" data-testid="export-test"
                        class="ml-2 rounded-md bg-slate-600 px-3 py-1 text-white disabled:opacity-50">Send test record</button>
                </p>
                <p class="text-xs text-slate-500" data-testid="export-last-test">{{ lastTestText }}</p>
                <div class="mt-3 flex flex-wrap gap-4 text-sm">
                    <span class="font-medium">Send</span>
                    <label v-for="k in KINDS" :key="k.key">
                        <input type="checkbox" v-model="settings.kinds![k.key]" :disabled="!info.endpoint" :data-testid="`export-kind-${k.key}`" /> {{ k.label }}
                    </label>
                </div>
                <div class="mt-2 flex flex-wrap items-center gap-4 text-sm">
                    <label><input type="checkbox" v-model="settings.content" :disabled="!info.endpoint" data-testid="export-content" /> Clipboard content</label>
                    <label>Content cap
                        <input v-model.number="settings.content_cap_kib" type="number" min="1" max="1024" :disabled="!info.endpoint" data-testid="export-cap"
                            class="w-24 rounded-md border-gray-300" /> KiB</label>
                    <button @click="save" :disabled="busy || !info.endpoint" data-testid="export-save"
                        class="rounded-md bg-slate-600 px-4 py-2 text-white disabled:opacity-50">Save settings</button>
                </div>
                <p class="mt-3 text-sm" data-testid="export-state">State: {{ stateText }}</p>
                <div v-if="info.endpoint || info.running" class="mt-2 flex gap-2">
                    <button v-if="info.state === 'stopped'" @click="openDialog" data-testid="export-start"
                        class="rounded-md bg-slate-600 px-4 py-2 text-white">Start export…</button>
                    <template v-else>
                        <button @click="stop" :disabled="busy" data-testid="export-stop"
                            class="rounded-md bg-slate-600 px-4 py-2 text-white disabled:opacity-50">Stop export</button>
                        <button v-if="info.endpoint" @click="openDialog" data-testid="export-from"
                            class="rounded-md bg-slate-600 px-4 py-2 text-white">Export from…</button>
                    </template>
                </div>
                <div v-if="dialog" class="mt-3 rounded-md border border-gray-300 p-3 text-sm" data-testid="export-dialog">
                    <label v-if="info.state === 'stopped' && info.position" class="block">
                        <input type="radio" value="continue" v-model="from" data-testid="export-from-continue" /> Continue from {{ positionText }}
                    </label>
                    <label v-if="info.state === 'stopped'" class="block">
                        <input type="radio" value="now" v-model="from" data-testid="export-from-now" /> From now
                    </label>
                    <label class="block">
                        <input type="radio" value="time" v-model="from" data-testid="export-from-time" /> From
                        <input type="datetime-local" step="1" v-model="fromTime" data-testid="export-from-input" class="rounded-md border-gray-300" />
                    </label>
                    <p class="mt-2 text-xs text-slate-500">A time before the current position sends those records again, with the same guids.
                        Clipboard content is never sent again: it was never stored.</p>
                    <div class="mt-2 flex gap-2">
                        <button @click="confirmStart" :disabled="busy" data-testid="export-confirm"
                            class="rounded-md bg-slate-600 px-4 py-2 text-white disabled:opacity-50">OK</button>
                        <button @click="dialog = false" class="rounded-md border px-4 py-2">Cancel</button>
                    </div>
                </div>
                <p v-if="heldText" class="mt-2 text-xs text-amber-700" data-testid="export-purge-held">{{ heldText }}</p>
            </template>
        </div>
    </section>
</template>
<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { getAuditExport, saveAuditExportSettings, startAuditExport, stopAuditExport, testAuditExport } from '@/utilities/api';
import type { AuditExportResponse, AuditExportSettings, ExportKinds } from '@/api';

const KINDS: { key: keyof ExportKinds; label: string }[] = [
    { key: 'conn', label: 'Connections' }, { key: 'file', label: 'Files' }, { key: 'login', label: 'Logins' },
    { key: 'alarm', label: 'Alarms' }, { key: 'console', label: 'Console' }, { key: 'clipboard', label: 'Clipboard' },
];
const info = ref<AuditExportResponse | null>(null);
const settings = ref<AuditExportSettings>({
    kinds: { conn: true, file: true, login: true, alarm: true, clipboard: true, console: true }, content: false, content_cap_kib: 64,
});
const loadError = ref('');
const busy = ref(false);
const dialog = ref(false);
const from = ref<'continue' | 'now' | 'time'>('now');
const fromTime = ref('');
let timer: number | undefined;

const errorText = (error: any): string => String(error?.response?.data ?? error?.response?.status ?? error);
const when = (t?: string | null): string => (t ? new Date(t).toLocaleString() : '');

const positionText = computed(() => when(info.value?.position?.through ?? info.value?.position?.kinds?.conn?.t));
const lastTestText = computed(() => {
    const t = info.value?.last_test;
    if (!t) return 'No test yet.';
    return t.ok ? `Last test: ${when(t.at)} — OK (HTTP ${t.status}, ${t.millis} ms)` : `Last test: ${when(t.at)} — failed: ${t.error}`;
});
const stateText = computed(() => {
    const i = info.value;
    if (!i) return '';
    switch (i.state) {
        case 'not_configured': return `Not configured (set auditExport.endpoint in the chart)${i.running ? '; still started: stop it' : ''}`;
        case 'stopped': return 'Stopped';
        case 'failing': return `Failing since ${when(i.position?.failing_since)}: ${i.position?.last_error ?? ''}`;
        default: return `Sending — position ${positionText.value}${i.lag_secs != null ? `, ${i.lag_secs} s behind` : ''}`;
    }
});
const heldText = computed(() => {
    const held = Object.entries(info.value?.purge_held ?? {});
    if (!held.length) return '';
    return 'Purge held by the export position: ' + held.map(([k, t]) => `${k} since ${new Date(t * 1000).toLocaleString()}`).join(', ');
});

function show(r: AuditExportResponse): void {
    info.value = r;
    settings.value = JSON.parse(JSON.stringify(r.settings));
}

function load(): void {
    getAuditExport().then((r) => { const first = !info.value; info.value = r; if (first) settings.value = JSON.parse(JSON.stringify(r.settings)); loadError.value = ''; })
        .catch((error) => { loadError.value = errorText(error); });
}

function run<T>(call: Promise<T>, done: (r: T) => void, what: string): void {
    busy.value = true;
    call.then(done).catch((error) => window.alert(`${what} failed: ${errorText(error)}`)).finally(() => { busy.value = false; });
}

function save(): void {
    const cap = settings.value.content_cap_kib;
    if (!Number.isInteger(cap) || cap! < 1 || cap! > 1024) {
        window.alert('Settings not saved: the content cap is 1 to 1024 KiB.');
        return;
    }
    run(saveAuditExportSettings(settings.value), (r) => { show(r); window.alert('Export settings saved.'); }, 'Save');
}

function sendTest(): void {
    run(testAuditExport(), () => load(), 'Test');
}

function stop(): void {
    run(stopAuditExport(), show, 'Stop');
}

function openDialog(): void {
    from.value = info.value?.state === 'stopped' ? (info.value?.position ? 'continue' : 'now') : 'time';
    fromTime.value = '';
    dialog.value = true;
}

function confirmStart(): void {
    let value: string = from.value;
    if (from.value === 'time') {
        const t = new Date(fromTime.value);
        if (!fromTime.value || Number.isNaN(t.getTime())) {
            window.alert('Choose a date and time.');
            return;
        }
        value = t.toISOString();
    }
    run(startAuditExport(value), (r) => { dialog.value = false; show(r); }, 'Start');
}

onMounted(() => {
    load();
    timer = window.setInterval(load, 5000);
});
onUnmounted(() => window.clearInterval(timer));
</script>
