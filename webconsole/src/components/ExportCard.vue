<template>
    <SettingsSection title="Audit export (SIEM)" testid="export">
        <p v-if="loadError" class="text-xs text-danger" data-testid="export-error">Cannot load the export: {{ loadError }}</p>
        <template v-if="info">
            <div class="flex flex-wrap items-center gap-2 text-[13px]">
                <span data-testid="export-endpoint">Endpoint: {{ info.endpoint ? `${info.endpoint} (from the chart)` : 'not configured' }}</span>
                <Button v-if="info.endpoint" @click="sendTest" :disabled="busy" data-testid="export-test">Send test record</Button>
            </div>
            <p class="text-xs text-muted" data-testid="export-last-test">{{ lastTestText }}</p>
            <div class="flex flex-wrap items-start gap-4 text-[13px]">
                <label class="flex h-7 items-center gap-2"><input type="checkbox" v-model="settings.content" :disabled="!info.endpoint" data-testid="export-content" /> Clipboard content</label>
                <Field label="SIEM payload limit (KiB)" :error="payloadError" for="export-payload">
                    <Input id="export-payload" v-model.number="settings.payload_kib" type="number" min="16" max="2048" :disabled="!info.endpoint"
                        data-testid="export-payload" class="w-28" @input="payloadError = ''" />
                </Field>
                <Button variant="primary" class="mt-5" @click="save" :disabled="busy || !info.endpoint" data-testid="export-save">Save settings</Button>
            </div>
            <p class="text-xs text-muted">Every kind of audit record goes out. SIEM payload limit: the largest request the api-server sends (16 to 2048 KiB).</p>
            <p class="flex flex-wrap items-center gap-2 text-[13px]" data-testid="export-state">
                <span>State:</span>
                <Badge :tone="stateTone">{{ stateText }}</Badge>
            </p>
            <div v-if="info.endpoint || info.running" class="flex gap-2">
                <Button v-if="info.state === 'stopped'" variant="primary" @click="openDialog" data-testid="export-start">Start export…</Button>
                <template v-else>
                    <Button @click="stop" :disabled="busy" data-testid="export-stop">Stop export</Button>
                    <Button v-if="info.endpoint" @click="openDialog" data-testid="export-from">Export from…</Button>
                </template>
            </div>
            <p v-if="heldText" class="text-xs text-warn" data-testid="export-purge-held">{{ heldText }}</p>
        </template>
        <Dialog :open="dialog" title="Export from" @close="dialog = false">
            <div v-if="info" class="flex flex-col gap-2" data-testid="export-dialog">
                <label v-if="info.state === 'stopped' && info.position" class="flex items-center gap-2">
                    <input type="radio" value="continue" v-model="from" data-testid="export-from-continue" /> Continue from {{ positionText }}
                </label>
                <label v-if="info.state === 'stopped'" class="flex items-center gap-2">
                    <input type="radio" value="now" v-model="from" data-testid="export-from-now" /> From now
                </label>
                <Field :error="timeError">
                    <label class="flex flex-wrap items-center gap-2">
                        <input type="radio" value="time" v-model="from" data-testid="export-from-time" /> From
                        <Input type="datetime-local" step="1" v-model="fromTime" data-testid="export-from-input" @input="timeError = ''" />
                    </label>
                </Field>
                <p class="text-xs text-muted">A time before the current position sends those records again, with the same guids.
                    Clipboard content is never sent again: it was never stored.</p>
            </div>
            <template #footer>
                <Button @click="dialog = false">Cancel</Button>
                <Button variant="primary" @click="confirmStart" :disabled="busy" data-testid="export-confirm">OK</Button>
            </template>
        </Dialog>
    </SettingsSection>
</template>
<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { getAuditExport, saveAuditExportSettings, startAuditExport, stopAuditExport, testAuditExport } from '@/utilities/api';
import type { AuditExportResponse, AuditExportSettings } from '@/api';
import Badge from '@/ui/Badge.vue';
import Button from '@/ui/Button.vue';
import Dialog from '@/ui/Dialog.vue';
import Field from '@/ui/Field.vue';
import Input from '@/ui/Input.vue';
import SettingsSection from '@/ui/SettingsSection.vue';
import { useToast } from '@/ui/toast';

const toast = useToast();
const payloadError = ref('');
const timeError = ref('');

const info = ref<AuditExportResponse | null>(null);
const settings = ref<AuditExportSettings>({ content: false, payload_kib: 1024 });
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
const stateTone = computed((): 'ok' | 'warn' | 'danger' | 'idle' => {
    switch (info.value?.state) {
        case 'failing': return 'danger';
        case 'stopped': case 'not_configured': return 'idle';
        default: return 'ok';
    }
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
    call.then(done).catch((error) => toast.error(`${what} failed: ${errorText(error)}`)).finally(() => { busy.value = false; });
}

function save(): void {
    const kib = settings.value.payload_kib ?? 0;
    if (!Number.isInteger(kib) || kib < 16 || kib > 2048) {
        payloadError.value = 'Settings not saved: the SIEM payload limit is 16 to 2048 KiB.';
        return;
    }
    payloadError.value = '';
    run(saveAuditExportSettings({ content: !!settings.value.content, payload_kib: kib }), (r) => { show(r); toast.ok('Export settings saved.'); }, 'Save');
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
    timeError.value = '';
    dialog.value = true;
}

function confirmStart(): void {
    let value: string = from.value;
    if (from.value === 'time') {
        const t = new Date(fromTime.value);
        if (!fromTime.value || Number.isNaN(t.getTime())) {
            timeError.value = 'Choose a date and time.';
            return;
        }
        timeError.value = '';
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
