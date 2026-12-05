<template>
  <div v-if="notFound" class="flex flex-col items-start gap-2 py-6" data-testid="conn-not-found">
    <p class="text-sm text-fg">Connection not found.</p>
    <a href="#" class="text-xs text-accent hover:underline" @click.prevent="goBack">← Audit log</a>
  </div>
  <div v-else-if="error" class="flex items-center gap-3 py-6">
    <p class="text-sm text-danger">{{ error }}</p>
    <Button size="sm" variant="secondary" @click="load">Retry</Button>
  </div>
  <div v-else-if="detail" class="flex flex-col gap-3" data-testid="conn-page">
    <header class="flex flex-wrap items-center gap-x-3 gap-y-2">
      <a href="#" class="text-xs text-accent hover:underline" @click.prevent="goBack">← Audit log</a>
      <span class="text-sm font-semibold text-fg">Connection</span>
      <span class="text-xs text-muted">
        <span class="font-mono text-fg">{{ c.remote }}</span> {{ c.remote_name }} ←
        <span class="font-mono text-fg">{{ c.peer_id }}</span> {{ c.peer_name }}
      </span>
      <span class="ml-auto inline-flex items-center gap-1.5 text-xs" data-testid="conn-status">
        <StatusDot :tone="status.tone" />{{ status.text }}
      </span>
      <Button v-if="c.active && !c.disconnect_requested" size="sm" variant="danger" data-testid="conn-disconnect" @click="disconnect">Disconnect</Button>
    </header>
    <KeyValue title="Summary" :rows="summary" testid-prefix="conn-field" />
    <section class="rounded border border-line bg-panel">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-line px-3 py-2">
        <h2 class="text-xs font-semibold text-fg">Timeline <span class="font-normal text-muted">· {{ rows.length }} events</span></h2>
        <div class="flex flex-wrap items-center gap-1">
          <Button v-if="c.active" size="sm" variant="secondary" data-testid="conn-refresh" @click="load">Refresh</Button>
          <Button v-for="k in KINDS" :key="k.key" size="sm" :variant="kind === k.key ? 'secondary' : 'ghost'"
            :data-testid="`conn-kind-${k.key}`" @click="kind = k.key">{{ k.label }}</Button>
        </div>
      </div>
      <p v-if="detail.truncated" class="px-3 py-2 text-xs text-warn" data-testid="conn-truncated">Showing the first 1000 events.</p>
      <DataTable :columns="columns" :rows="rows" :row-key="(r: Row) => r.key" :loading="false" empty="No events"
        testid="conn-timeline" row-testid="conn-event">
        <template #cell-time="{ row }"><span class="whitespace-nowrap font-mono">{{ formatTime(row.time) }}</span></template>
        <template #cell-kind="{ row }">{{ KIND_LABEL[row.kind] }}</template>
        <template #cell-what="{ row }"><span class="whitespace-nowrap">{{ row.what }}</span></template>
        <template #cell-detail="{ row }"><span class="text-muted">{{ row.detail }}</span></template>
      </DataTable>
    </section>
  </div>
  <p v-else class="py-6 text-xs text-muted">Loading…</p>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import { AuditApi, type AuditConnDetail, type AuditConnLog } from '@/api';
import { useUserStore } from '@/stores/sctgDeskStore';
import Button from '@/ui/Button.vue';
import DataTable from '@/ui/DataTable.vue';
import KeyValue, { type KeyValueRow } from '@/ui/KeyValue.vue';
import StatusDot from '@/ui/StatusDot.vue';
import { useConfirm } from '@/ui/confirm';
import { usePageTitle } from '@/ui/nav';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { getAuditConn } from '@/utilities/api';
import { alarmLabel, authLabel, clipboardDirectionLabel, connStatus, connTypeLabel, fileCountLabel, fileDirectionLabel, formatTime } from '@/utilities/audit';

type Kind = 'conn' | 'file' | 'clipboard' | 'alarm';
interface Row { key: string; time: number; kind: Kind; what: string; detail: string }

const props = defineProps<{ guid: string }>();
const router = useRouter();
const confirm = useConfirm();
const title = usePageTitle();
const detail = ref<AuditConnDetail | null>(null);
const notFound = ref(false);
const error = ref('');
const kind = ref<'all' | Kind>('all');
const KINDS = [{ key: 'all', label: 'All' }, { key: 'file', label: 'Files' }, { key: 'clipboard', label: 'Clipboard' }, { key: 'alarm', label: 'Alarms' }] as const;
const KIND_LABEL: Record<Kind, string> = { conn: 'Connection', file: 'File', clipboard: 'Clipboard', alarm: 'Alarm' };
const ACTION: Record<string, string> = { open: 'Opened', authorized: 'Authorized', note: 'Note', disconnect_request: 'Disconnect requested', close: 'Closed' };

const c = computed(() => detail.value?.conn as AuditConnLog);
const status = computed(() => connStatus(c.value));

function duration(from: number, to: number): string {
    const m = Math.round((to - from) / 60);
    return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

const summary = computed<KeyValueRow[]>(() => {
    const r = c.value; if (!r) return [];
    const end = r.end_time ? `${formatTime(r.end_time)} (${duration(r.created_at, r.end_time)})`
        : `— (${duration(r.created_at, Date.now() / 1000)} so far)`;
    return [
        { key: 'device', label: 'Device', value: r.remote_name ? `${r.remote} ${r.remote_name}` : r.remote,
          to: { name: 'device', params: { id: r.remote } } },
        { key: 'viewer', label: 'Viewer', value: [r.peer_id, r.peer_name].filter(Boolean).join(' ') },
        { key: 'user', label: 'User', value: r.user ?? '' },
        { key: 'type', label: 'Type', value: connTypeLabel(r.conn_type) },
        { key: 'auth', label: 'Auth', value: authLabel(r.primary_auth, r.two_factor) },
        { key: 'ip', label: 'Address', value: r.ip ?? '', mono: true },
        { key: 'start', label: 'Start', value: formatTime(r.created_at) },
        { key: 'end', label: 'End', value: end },
        { key: 'note', label: 'Note', value: r.note ?? '' },
    ];
});

function describe(kind: Kind, row: any): [string, string] {
    if (kind === 'conn') {
        const i = row.info ?? {};
        if (row.action === 'open') return [ACTION.open, i.ip ? `from ${i.ip}` : ''];
        if (row.action === 'authorized') return [ACTION.authorized, [authLabel(i.primary_auth, i.two_factor), connTypeLabel(row.conn_type)].filter(Boolean).join(' · ')];
        if (row.action === 'note') return [ACTION.note, row.note ?? ''];
        if (row.action === 'close') return [ACTION.close, i.reason ? `reason: ${i.reason}` : ''];
        return [ACTION[row.action] ?? row.action, ''];
    }
    if (kind === 'file') return [fileDirectionLabel(row.type), `${row.path} (${fileCountLabel(row) || '1'})`];
    if (kind === 'clipboard') return [clipboardDirectionLabel(row.type), `${row.format}, ${row.size} B${row.truncated ? ` (cut from ${row.orig_size} B)` : ''}`];
    return [alarmLabel(row.typ), [row.info?.ip, row.info?.id, row.info?.name].filter(Boolean).join(' / ')];
}

const rows = computed<Row[]>(() => (detail.value?.events ?? [])
    .filter((e) => kind.value === 'all' || e.kind === kind.value)
    .map((e, i) => { const [what, d] = describe(e.kind as Kind, e.row); return { key: String(i), time: e.time, kind: e.kind as Kind, what, detail: d }; }));

const h = createColumnHelper<typeof tableFeatures, Row>();
const col = (id: string, header: string): Col<Row> => h.display({ id, header });
const columns = [col('time', 'Time'), col('kind', 'Kind'), col('what', 'What'), col('detail', 'Details')];

function goBack(): void {
    const prev = window.history.state?.back as string | null | undefined;
    if (prev && prev.startsWith('/ui/audit') && !prev.startsWith('/ui/audit/conn/')) router.back();
    else router.push({ name: 'audit', query: { kind: 'conn' } });
}

function load(): void {
    getAuditConn(props.guid)
        .then((d) => { detail.value = d; error.value = ''; title.value = 'Connection'; })
        .catch((e) => {
            if (e?.response?.status === 404) notFound.value = true;
            else error.value = `Connection not loaded: ${e?.response?.status ?? e}`;
        });
}

async function disconnect(): Promise<void> {
    const r = c.value;
    if (!(await confirm({ title: 'Disconnect viewer', body: `Disconnect ${r.peer_name || r.peer_id || 'this viewer'} from ${r.remote_name || r.remote}?`, ok: 'Disconnect', danger: true }))) return;
    new AuditApi(useUserStore().api_configuration).auditsConnDisconnect(r.guid).then(load)
        .catch((e) => { error.value = `Not disconnected: ${e?.response?.status ?? e}`; });
}

onMounted(load);
</script>
