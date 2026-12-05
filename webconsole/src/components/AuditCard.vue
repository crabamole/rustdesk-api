<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <div class="flex flex-col gap-3">
        <div class="flex flex-wrap gap-1">
            <button v-for="tab in TABS" :key="tab.key" type="button" @click="setKind(tab.key)"
                :class="[activeTab === tab.key ? 'bg-line text-fg' : 'text-muted hover:text-fg', 'h-7 rounded px-3 text-[13px] font-medium']">
                {{ tab.label }}
            </button>
        </div>
        <Toolbar>
            <Input v-if="hasDevice" v-model="deviceFilter" type="text" class="w-full max-w-xs"
                :placeholder="activeTab === 'conn' ? 'Device ID or name' : 'Filter by device'" />
            <Input v-model="userFilter" type="text" class="w-40" placeholder="User" data-testid="audit-filter-user" />
            <template v-if="activeTab === 'conn'">
                <Input v-model="viewerFilter" type="text" class="w-48" placeholder="Viewer ID, name or IP" data-testid="audit-filter-viewer" />
                <label class="flex items-center gap-1 text-xs text-muted">From
                    <Input v-model="fromInput" type="datetime-local" data-testid="audit-filter-from" /></label>
                <label class="flex items-center gap-1 text-xs text-muted">To
                    <Input v-model="toInput" type="datetime-local" data-testid="audit-filter-to" /></label>
            </template>
            <Select v-if="activeTab === 'conn'" v-model="connType">
                <option value="">Any type</option>
                <option v-for="(label, code) in CONN_TYPES" :key="code" :value="code">{{ label }}</option>
            </Select>
            <Select v-if="activeTab === 'login'" v-model="outcome" data-testid="audit-outcome">
                <option value="">Any outcome</option>
                <option v-for="(label, code) in LOGIN_OUTCOMES" :key="code" :value="code">{{ label }}</option>
            </Select>
        </Toolbar>
        <DataTable :columns="columns" :rows="rows" :row-key="(r: any) => r.guid" :loading="loading" empty="No entries"
            testid="audit-table" row-testid="audit-row"
            :clickable="activeTab === 'conn'" @row-click="(r: any) => activeTab === 'conn' && router.push({ name: 'audit-conn', params: { guid: r.guid } })">
            <template #cell-time="{ row }"><span class="whitespace-nowrap">{{ formatTime(row.created_at) }}</span></template>
            <template #cell-end="{ row }">
                <template v-if="row.active">
                    <span v-if="row.disconnect_requested" data-testid="audit-disconnecting">Disconnecting…</span>
                    <span v-else class="inline-flex items-center gap-2">
                        <span :class="connStatus(row).tone === 'ok' ? 'text-ok' : 'text-warn'" data-testid="audit-conn-status">{{ connStatus(row).text }}</span>
                        <Button variant="danger" @click.stop="disconnect(row)" data-testid="audit-disconnect">Disconnect</Button></span>
                </template>
                <span v-else class="whitespace-nowrap">{{ formatTime(row.end_time) }}</span>
            </template>
            <template #cell-device="{ row }">
                <span class="font-mono text-fg">{{ row.remote }}</span> <span v-if="row.remote_name" class="text-muted">{{ row.remote_name }}</span>
            </template>
            <template #cell-viewer="{ row }">
                <span v-if="row.peer_id" class="font-mono text-fg">{{ row.peer_id }}</span> <span class="text-muted">{{ row.peer_name }}</span>
            </template>
            <template #cell-viewer-machine="{ row }"><span data-testid="audit-viewer-machine">{{ machineLabel(row.peer_hostname, row.peer_os, row.peer_login_ip) }}</span></template>
            <template #cell-user="{ row }">{{ row.user }}</template>
            <template #cell-ip="{ row }"><span class="font-mono">{{ row.ip }}</span></template>
            <template #cell-type="{ row }">{{ connTypeLabel(row.conn_type) }}</template>
            <template #cell-auth="{ row }">{{ authLabel(row.primary_auth, row.two_factor) }}</template>
            <template #cell-note="{ row }">{{ row.note }}</template>
            <template #cell-remote="{ row }">
                <span class="font-mono text-fg">{{ row.remote }}</span> <span v-if="row.remote_name" class="text-muted">{{ row.remote_name }}</span>
            </template>
            <template #cell-conn="{ row }">
                <RouterLink v-if="row.conn" :to="{ name: 'audit-conn', params: { guid: row.conn } }"
                    class="text-accent hover:underline" data-testid="audit-conn-link" @click.stop>Open →</RouterLink>
                <span v-else class="text-muted">—</span>
            </template>
            <template #cell-peer-id="{ row }"><span class="font-mono">{{ row.peer_id }}</span></template>
            <template #cell-file-direction="{ row }">{{ fileDirectionLabel(row.type) }}</template>
            <template #cell-path="{ row }">{{ row.path }}</template>
            <template #cell-files="{ row }">{{ fileCountLabel(row) }}</template>
            <template #cell-clipboard-direction="{ row }">{{ clipboardDirectionLabel(row.type) }}</template>
            <template #cell-format="{ row }">{{ row.format }}</template>
            <template #cell-size="{ row }">{{ row.size }} B<span v-if="row.truncated"> (cut from {{ row.orig_size }} B)</span></template>
            <template #cell-outcome="{ row }">
                <Badge class="whitespace-nowrap" :tone="row.outcome === 'ok' ? 'ok' : 'danger'">{{ loginOutcomeLabel(row.outcome) }}</Badge>
            </template>
            <template #cell-client="{ row }">{{ loginClientLabel(row.client) }}</template>
            <template #cell-rustdesk-id="{ row }"><span class="font-mono">{{ row.rustdesk_id }}</span></template>
            <template #cell-machine="{ row }">{{ machineLabel(row.hostname, row.os) }}</template>
            <template #cell-login-detail="{ row }">{{ row.detail }}</template>
            <template #cell-operator="{ row }">{{ row.operator }}</template>
            <template #cell-area="{ row }">{{ consoleAreaLabel(row.typ) }}</template>
            <template #cell-action="{ row }"><span class="whitespace-nowrap">{{ consoleActionLabel(row.iop) }}</span></template>
            <template #cell-console-detail="{ row }">{{ consoleDetails(row.info) }}</template>
            <template #cell-alarm-device="{ row }">
                <span class="font-mono text-fg">{{ row.device }}</span> <span v-if="row.device_name" class="text-muted">{{ row.device_name }}</span>
            </template>
            <template #cell-alarm-type="{ row }">{{ alarmLabel(row.typ) }}</template>
            <template #cell-alarm-detail="{ row }">{{ alarmDetails(row.info) }}</template>
        </DataTable>
        <div class="flex flex-wrap items-center gap-3">
            <Pager :current="current" :total="total" :page-size="PAGE_SIZE" @go="(n: number) => (current = n)" />
            <span class="text-xs" role="status">{{ message }}</span>
        </div>
    </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { AuditApi, AuditAlarmLog, AuditClipboardLog, AuditConnLog, AuditConsoleLog, AuditFileLog, AuditLoginLog } from '@/api';
import { useUserStore } from '@/stores/sctgDeskStore';
import Badge from '@/ui/Badge.vue';
import Button from '@/ui/Button.vue';
import DataTable from '@/ui/DataTable.vue';
import Input from '@/ui/Input.vue';
import Pager from '@/ui/Pager.vue';
import Select from '@/ui/Select.vue';
import Toolbar from '@/ui/Toolbar.vue';
import { useConfirm } from '@/ui/confirm';
import { usePageSummary } from '@/ui/nav';
import { listAuditConns } from '@/utilities/api';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { CONN_TYPES, LOGIN_OUTCOMES, alarmLabel, authLabel, clipboardDirectionLabel, connStatus, connTypeLabel, consoleActionLabel, consoleAreaLabel, consoleDetails, fileCountLabel, fileDirectionLabel, formatTime, likePattern, loginClientLabel, loginOutcomeLabel, machineLabel, toLocalInput, toSeconds } from '@/utilities/audit';

const PAGE_SIZE = 20;
const TABS = [
    { key: 'conn', label: 'Connections' },
    { key: 'file', label: 'Files' },
    { key: 'clipboard', label: 'Clipboard' },
    { key: 'alarm', label: 'Alarms' },
    { key: 'login', label: 'Logins' },
    { key: 'console', label: 'Console' },
] as const;

type Kind = (typeof TABS)[number]['key'];

const route = useRoute();
const router = useRouter();
const confirm = useConfirm();
const summary = usePageSummary();
const initialKind = TABS.find((t) => t.key === route.query.kind)?.key ?? 'conn';
const activeTab = ref<Kind>(initialKind);
const loading = ref(true);
const str = (v: unknown) => (typeof v === 'string' ? v : '');
const num = (v: unknown) => (typeof v === 'string' && v !== '' && !Number.isNaN(Number(v)) ? Number(v) : undefined);
const deviceFilter = ref(str(route.query.device));
const userFilter = ref(str(route.query.user));
const viewerFilter = ref(str(route.query.viewer));
const fromInput = ref(toLocalInput(num(route.query.from)));
const toInput = ref(toLocalInput(num(route.query.to)));
const connType = ref<number | ''>(route.query.conn_type === undefined ? '' : num(route.query.conn_type) ?? '');
const outcome = ref('');
const current = ref(1);
const total = ref(0);
const connRows = ref([] as AuditConnLog[]);
const fileRows = ref([] as AuditFileLog[]);
const clipboardRows = ref([] as AuditClipboardLog[]);
const alarmRows = ref([] as AuditAlarmLog[]);
const consoleRows = ref([] as AuditConsoleLog[]);
const loginRows = ref([] as AuditLoginLog[]);
const message = ref('');

const rows = computed(() => {
    if (activeTab.value === 'conn') return connRows.value;
    if (activeTab.value === 'file') return fileRows.value;
    if (activeTab.value === 'clipboard') return clipboardRows.value;
    if (activeTab.value === 'login') return loginRows.value;
    if (activeTab.value === 'console') return consoleRows.value;
    return alarmRows.value;
});

const h = createColumnHelper<typeof tableFeatures, any>();
const col = (id: string, header: string): Col<any> => h.display({ id, header });
const COLUMNS: Record<Kind, Col<any>[]> = {
    conn: [col('time', 'Start'), col('end', 'End'), col('device', 'Device'), col('viewer', 'Viewer'), col('viewer-machine', 'Viewer machine (self-reported)'),
        col('user', 'User'), col('ip', 'Address'), col('type', 'Type'), col('auth', 'Authentication'), col('note', 'Note')],
    file: [col('time', 'Time'), col('remote', 'Device'), col('peer-id', 'Viewer'), col('user', 'User'), col('file-direction', 'Direction'),
        col('path', 'Path'), col('files', 'Files'), col('ip', 'Address'), col('conn', 'Connection')],
    clipboard: [col('time', 'Time'), col('remote', 'Device'), col('peer-id', 'Viewer'), col('user', 'User'), col('clipboard-direction', 'Direction'),
        col('format', 'Format'), col('size', 'Size'), col('ip', 'Address'), col('conn', 'Connection')],
    login: [col('time', 'Time'), col('user', 'User'), col('outcome', 'Outcome'), col('client', 'Client'), col('rustdesk-id', 'ID (self-reported)'),
        col('machine', 'Machine (self-reported)'), col('ip', 'Address'), col('login-detail', 'Details')],
    console: [col('time', 'Time'), col('operator', 'Operator'), col('area', 'Area'), col('action', 'Action'), col('console-detail', 'Details')],
    alarm: [col('time', 'Time'), col('alarm-device', 'Device'), col('user', 'User'), col('alarm-type', 'Type'), col('alarm-detail', 'Details'), col('conn', 'Connection')],
};
const columns = computed(() => COLUMNS[activeTab.value]);
const hasDevice = computed(() => activeTab.value !== 'login' && activeTab.value !== 'console');

function setKind(kind: Kind): void {
    activeTab.value = kind;
    syncQuery();
}

function syncQuery(): void {
    const q: Record<string, string> = { kind: activeTab.value };
    if (deviceFilter.value) q.device = deviceFilter.value;
    if (userFilter.value) q.user = userFilter.value;
    if (activeTab.value === 'conn') {
        if (viewerFilter.value) q.viewer = viewerFilter.value;
        if (connType.value !== '') q.conn_type = String(connType.value);
        const f = toSeconds(fromInput.value), t = toSeconds(toInput.value);
        if (f !== undefined) q.from = String(f);
        if (t !== undefined) q.to = String(t);
    }
    router.replace({ query: q });
}

function api(): AuditApi {
    return new AuditApi(useUserStore().api_configuration);
}

function fail(error: any): void {
    loading.value = false;
    console.error(error);
    message.value = `Failed: ${error?.response?.data ?? error}`;
}

function alarmDetails(info: any): string {
    const parts = [info?.ip, info?.id, info?.name].filter(Boolean);
    return parts.join(' / ');
}

// Guards against an older response (slow network, fast typing) overwriting a newer one.
let requestId = 0;
let filterTimer: ReturnType<typeof setTimeout> | undefined;

function load(): void {
    const id = ++requestId;
    message.value = '';
    const pattern = likePattern(deviceFilter.value);
    const user = likePattern(userFilter.value);
    if (activeTab.value === 'conn') {
        listAuditConns(current.value, PAGE_SIZE, {
            device: pattern, connType: connType.value === '' ? undefined : Number(connType.value),
            user, viewer: likePattern(viewerFilter.value),
            from: toSeconds(fromInput.value), to: toSeconds(toInput.value),
        })
            .then((r) => { if (id === requestId) { connRows.value = r.data; total.value = r.total; loading.value = false; } })
            .catch((error) => { if (id === requestId) fail(error); });
    } else if (activeTab.value === 'file') {
        api().auditsFile(current.value, PAGE_SIZE, undefined, pattern, user)
            .then((r) => { if (id === requestId) { fileRows.value = r.data.data; total.value = r.data.total; loading.value = false; } })
            .catch((error) => { if (id === requestId) fail(error); });
    } else if (activeTab.value === 'clipboard') {
        api().auditsClipboard(current.value, PAGE_SIZE, undefined, pattern, user)
            .then((r) => { if (id === requestId) { clipboardRows.value = r.data.data; total.value = r.data.total; loading.value = false; } })
            .catch((error) => { if (id === requestId) fail(error); });
    } else if (activeTab.value === 'login') {
        api().auditsLogin(current.value, PAGE_SIZE, undefined, user, outcome.value || undefined)
            .then((r) => { if (id === requestId) { loginRows.value = r.data.data; total.value = r.data.total; loading.value = false; } })
            .catch((error) => { if (id === requestId) fail(error); });
    } else if (activeTab.value === 'console') {
        api().auditsConsole(current.value, PAGE_SIZE, undefined, user)
            .then((r) => { if (id === requestId) { consoleRows.value = r.data.data; total.value = r.data.total; loading.value = false; } })
            .catch((error) => { if (id === requestId) fail(error); });
    } else {
        api().auditsAlarm(current.value, PAGE_SIZE, undefined, pattern, user)
            .then((r) => { if (id === requestId) { alarmRows.value = r.data.data; total.value = r.data.total; loading.value = false; } })
            .catch((error) => { if (id === requestId) fail(error); });
    }
}

async function disconnect(row: AuditConnLog): Promise<void> {
    if (!(await confirm({ title: 'Disconnect viewer', body: `Disconnect ${row.peer_name || row.peer_id || 'this viewer'} from ${row.remote_name || row.remote}?`, ok: 'Disconnect', danger: true }))) return;
    api().auditsConnDisconnect(row.guid).then(load).catch(fail);
}

watch(total, () => { summary.value = String(total.value); });
watch([activeTab, connType, outcome], () => { current.value = 1; syncQuery(); load(); });
watch([deviceFilter, userFilter, viewerFilter, fromInput, toInput], () => {
    current.value = 1;
    syncQuery();
    clearTimeout(filterTimer);
    filterTimer = setTimeout(load, 300);
});
watch(current, load);
onMounted(load);
</script>
