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
    <Toolbar>
      <Input v-model="list.q.value" type="search" placeholder="Search ID or hostname" class="w-full max-w-sm" />
      <Select v-model="statusFilter" data-testid="device-online-filter">
        <option value="">Any status</option>
        <option value="online">Online</option>
        <option value="offline">Offline</option>
        <option value="disabled">Disabled</option>
      </Select>
      <Select v-if="webhook.device_admission" v-model="filter" data-testid="device-admission-filter">
        <option :value="undefined">All devices</option>
        <option :value="0">Pending</option>
        <option :value="2">Rejected</option>
      </Select>
      <template #actions>
        <ColumnMenu v-model:hidden="hidden" :columns="CHOOSABLE" testid="device-columns" />
      </template>
    </Toolbar>
    <p v-if="webhook.enabled" data-testid="admission-webhook" class="text-xs text-muted">
      Admission webhook: {{ webhook.url }} · public key
      <CopyText :value="webhook.public_key" testid="admission-webhook-key" />
    </p>
    <DataTable :columns="columns" :rows="list.items.value" :row-key="(p: Peer) => p.guid" :loading="loading" :error="error"
      empty="No devices" testid="devices-table"
      :hidden="hidden" clickable @row-click="(p: Peer) => router.push({ name: 'device', params: { id: p.id } })">
      <template #cell-device="{ row }">
        <div class="font-semibold">{{ row.info.hostname }}</div>
        <div @click.stop><CopyText :value="row.id" /></div>
      </template>
      <template #cell-status="{ row }">
        <span class="inline-flex items-center gap-1.5">
          <StatusDot :tone="row.status !== 0 && isOnline(row.last_online) ? 'ok' : 'idle'" />
          <Badge v-if="row.status === 0" tone="danger" data-testid="device-disabled">Disabled</Badge>
          <template v-else>{{ isOnline(row.last_online) ? 'Online' : 'Offline' }}</template>
        </span>
      </template>
      <template #cell-admission="{ row }">
        <Badge :tone="admissionTone[row.admission]" data-testid="device-admission">{{ row.admission }}</Badge>
        <div v-if="row.admission_webhook_result" data-testid="device-webhook-result" class="max-w-52 truncate text-muted"
          :title="webhookLine(row)">{{ webhookLine(row) }}</div>
      </template>
      <template #cell-user="{ row }">{{ row.info.username }}</template>
      <template #cell-os="{ row }">{{ row.info.os }}</template>
      <template #cell-ip="{ row }"><span class="font-mono">{{ row.info.ip }}</span></template>
      <template #cell-version="{ row }"><span class="font-mono" data-testid="device-version">{{ row.info.version || '—' }}</span></template>
      <template #cell-seen="{ row }">
        <span data-testid="device-last-seen" :title="shortTime(row.last_online)">{{ isOnline(row.last_online) ? 'now' : ago(row.last_online) }}</span>
      </template>
      <template #cell-actions="{ row }">
        <div @click.stop><RowMenu :items="actions(row)" testid="device-actions" /></div>
      </template>
    </DataTable>
    <Pager :current="list.current.value" :total="list.total.value" :page-size="list.pageSize" @go="list.load" />
  </div>
</template>
<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import Badge from '@/ui/Badge.vue';
import ColumnMenu from '@/ui/ColumnMenu.vue';
import CopyText from '@/ui/CopyText.vue';
import DataTable from '@/ui/DataTable.vue';
import Input from '@/ui/Input.vue';
import Pager from '@/ui/Pager.vue';
import RowMenu, { type RowAction } from '@/ui/RowMenu.vue';
import Select from '@/ui/Select.vue';
import StatusDot from '@/ui/StatusDot.vue';
import Toolbar from '@/ui/Toolbar.vue';
import { usePageSummary } from '@/ui/nav';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { getAdmissionWebhook, listPeers } from '@/utilities/api';
import { admissionTone, ago, isOnline, shortTime } from '@/utilities/devices';
import { useDeviceActions } from '@/utilities/deviceActions';
import { usePagedList } from '@/utilities/paged';
import { Admission, AdmissionWebhookInfo, Peer } from '@/api';

const summary = usePageSummary();
const route = useRoute();
const router = useRouter();
const COLUMNS_KEY = 'console-devices-columns';
const CHOOSABLE = [
    { id: 'user', label: 'Desktop user' }, { id: 'os', label: 'OS' }, { id: 'version', label: 'Version' },
    { id: 'ip', label: 'IP' }, { id: 'seen', label: 'Last seen' },
];

function readHidden(): string[] {
    try {
        const saved = JSON.parse(localStorage.getItem(COLUMNS_KEY) ?? 'null');
        if (Array.isArray(saved)) return saved.filter((s) => typeof s === 'string');
    } catch { /* storage blocked or bad JSON: use the default */ }
    return window.matchMedia('(min-width: 768px)').matches ? [] : ['ip', 'version'];
}
const hidden = ref<string[]>(readHidden());
watch(hidden, (h) => { try { localStorage.setItem(COLUMNS_KEY, JSON.stringify(h)); } catch { /* not kept */ } });

const queryBool = (v: unknown) => (v === 'true' ? true : v === 'false' ? false : undefined);
const queryNum = (v: unknown) => (v === '0' || v === '2' ? Number(v) : undefined);
type StatusFilter = '' | 'online' | 'offline' | 'disabled';
const initialStatus = (): StatusFilter => {
    if (route.query.status === '0') return 'disabled';
    const o = queryBool(route.query.online);
    return o === undefined ? '' : o ? 'online' : 'offline';
};
const statusFilter = ref<StatusFilter>(initialStatus());
const online = computed(() => (statusFilter.value === 'online' ? true : statusFilter.value === 'offline' ? false : undefined));
const disabledOnly = computed(() => (statusFilter.value === 'disabled' ? 0 : undefined));
const filter = ref<number | undefined>(queryNum(route.query.admission));
const list = usePagedList((current, pageSize, q) => listPeers(current, pageSize, q, filter.value, online.value, disabledOnly.value));
list.q.value = typeof route.query.q === 'string' ? route.query.q : '';

// The filters live in the URL, so Back from a device page returns to the same list.
watch([list.q, statusFilter, filter], () => {
    const query: Record<string, string> = {};
    if (list.q.value) query.q = list.q.value;
    if (online.value !== undefined) query.online = String(online.value);
    if (disabledOnly.value !== undefined) query.status = String(disabledOnly.value);
    if (filter.value !== undefined) query.admission = String(filter.value);
    router.replace({ query });
});
const loading = ref(true);
const error = ref('');
const webhook = ref<AdmissionWebhookInfo>({ device_admission: false, enabled: false, url: '', public_key: '' });
const { admissionActions, moreActions } = useDeviceActions(webhook, () => reload(list.current.value));
function actions(peer: Peer): RowAction[] { return [...admissionActions(peer), ...moreActions(peer)]; }

const h = createColumnHelper<typeof tableFeatures, Peer>();
const columns = computed<Col<Peer>[]>(() => [
    h.display({ id: 'device', header: 'Device' }),
    h.display({ id: 'status', header: 'Status' }),
    ...(webhook.value.device_admission ? [h.display({ id: 'admission', header: 'Admission' })] : []),
    h.display({ id: 'user', header: 'Desktop user' }),
    h.display({ id: 'os', header: 'OS' }),
    h.display({ id: 'version', header: 'Version' }),
    h.display({ id: 'ip', header: 'IP' }),
    h.display({ id: 'seen', header: 'Last seen' }),
    h.display({ id: 'actions', header: '' }),
]);

watch([filter, statusFilter], () => reload(1));

watch([list.items, list.total, webhook], () => {
    const total = list.total.value;
    if (total > list.pageSize) { summary.value = `${total} devices`; return; }
    const online_ = list.items.value.filter((p) => isOnline(p.last_online)).length;
    const pending = list.items.value.filter((p) => p.admission === Admission.Pending).length;
    summary.value = webhook.value.device_admission
        ? `${total} devices · ${online_} online · ${pending} pending`
        : `${total} devices · ${online_} online`;
});

function reload(n?: number): Promise<void> {
    return list.load(n).then(() => { error.value = ''; }).catch((e) => { error.value = `Devices not loaded: ${e?.response?.status ?? e}`; }).finally(() => { loading.value = false; });
}

function webhookLine(peer: Peer): string {
    return `Webhook: ${peer.admission_webhook_result}${peer.admission_webhook_at ? `, ${shortTime(peer.admission_webhook_at)}` : ''}`;
}

onMounted(() => {
    reload(1);
    getAdmissionWebhook().then((info) => (webhook.value = info)).catch(() => undefined);
});
</script>
