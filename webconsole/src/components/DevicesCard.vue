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
      <Select v-if="webhook.device_admission" v-model="filter" data-testid="device-admission-filter">
        <option :value="undefined">All devices</option>
        <option :value="0">Pending</option>
        <option :value="2">Rejected</option>
      </Select>
    </Toolbar>
    <p v-if="webhook.enabled" data-testid="admission-webhook" class="text-xs text-muted">
      Admission webhook: {{ webhook.url }} · public key
      <CopyText :value="webhook.public_key" testid="admission-webhook-key" />
    </p>
    <DataTable :columns="columns" :rows="list.items.value" :row-key="(p: Peer) => p.guid" :loading="loading" :error="error"
      empty="No devices" testid="devices-table">
      <template #cell-device="{ row }">
        <div class="font-semibold">{{ row.info.hostname }}</div>
        <CopyText :value="row.id" />
      </template>
      <template #cell-status="{ row }">
        <span class="inline-flex items-center gap-1.5">
          <StatusDot :tone="online(row) ? 'ok' : 'idle'" />
          {{ online(row) ? 'Online' : row.status === 1 ? 'Offline' : 'Disabled' }}
        </span>
        <div v-if="!online(row) && row.last_online" class="whitespace-nowrap text-muted">Last seen {{ shortTime(row.last_online) }}</div>
      </template>
      <template #cell-admission="{ row }">
        <Badge :tone="admissionTone[row.admission]" data-testid="device-admission">{{ row.admission }}</Badge>
        <div v-if="row.admission_webhook_result" data-testid="device-webhook-result" class="max-w-52 truncate text-muted"
          :title="webhookLine(row)">{{ webhookLine(row) }}</div>
      </template>
      <template #cell-user="{ row }">{{ row.info.username }}</template>
      <template #cell-os="{ row }">{{ row.info.os }}</template>
      <template #cell-ip="{ row }"><span class="font-mono">{{ row.info.ip }}</span></template>
      <template #cell-actions="{ row }">
        <RowMenu :items="actions(row)" testid="device-actions" />
      </template>
    </DataTable>
    <Pager :current="list.current.value" :total="list.total.value" :page-size="list.pageSize" @go="list.load" />
  </div>
</template>
<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import Badge from '@/ui/Badge.vue';
import CopyText from '@/ui/CopyText.vue';
import DataTable from '@/ui/DataTable.vue';
import Input from '@/ui/Input.vue';
import Pager from '@/ui/Pager.vue';
import RowMenu, { type RowAction } from '@/ui/RowMenu.vue';
import Select from '@/ui/Select.vue';
import StatusDot from '@/ui/StatusDot.vue';
import Toolbar from '@/ui/Toolbar.vue';
import { useConfirm } from '@/ui/confirm';
import { usePageSummary } from '@/ui/nav';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { useToast } from '@/ui/toast';
import { askAdmissionWebhook, getAdmissionWebhook, listPeers, resetPeerKey, setPeerAdmission } from '@/utilities/api';
import { usePagedList } from '@/utilities/paged';
import { Admission, AdmissionWebhookInfo, Peer } from '@/api';

const toast = useToast();
const confirm = useConfirm();
const summary = usePageSummary();
const filter = ref<number | undefined>(undefined);
const list = usePagedList((current, pageSize, q) => listPeers(current, pageSize, q, filter.value));
const loading = ref(true);
const error = ref('');
const admissions = [
    { state: Admission.Admitted, label: 'Admit', testid: 'device-admit' },
    { state: Admission.Rejected, label: 'Reject', testid: 'device-reject' },
    { state: Admission.Pending, label: 'Move to pending', testid: 'device-pending' },
];
const admissionTone: Record<string, 'ok' | 'warn' | 'danger'> = {
    [Admission.Admitted]: 'ok',
    [Admission.Pending]: 'warn',
    [Admission.Rejected]: 'danger',
};

// Postgres text timestamps: "2026-11-22 08:50:12.707502+00".
function toTime(value: string): number {
    return Date.parse(value.replace(' ', 'T').replace(/([+-]\d\d)$/, '$1:00'));
}

// Devices send a heartbeat every 15 s.
function online(peer: { status: number; last_online: string }): boolean {
    const t = toTime(peer.last_online);
    return peer.status === 1 && !Number.isNaN(t) && Date.now() - t < 60_000;
}

function shortTime(value: string): string {
    const t = toTime(value);
    return Number.isNaN(t) ? value : new Date(t).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

const webhook = ref<AdmissionWebhookInfo>({ device_admission: false, enabled: false, url: '', public_key: '' });

const h = createColumnHelper<typeof tableFeatures, Peer>();
const columns = computed<Col<Peer>[]>(() => [
    h.display({ id: 'device', header: 'Device' }),
    h.display({ id: 'status', header: 'Status' }),
    ...(webhook.value.device_admission ? [h.display({ id: 'admission', header: 'Admission' })] : []),
    h.display({ id: 'user', header: 'Desktop user' }),
    h.display({ id: 'os', header: 'OS' }),
    h.display({ id: 'ip', header: 'IP' }),
    h.display({ id: 'actions', header: '' }),
]);

watch(filter, () => reload(1));

watch([list.items, list.total, webhook], () => {
    const total = list.total.value;
    if (total > list.pageSize) { summary.value = `${total} devices`; return; }
    const online_ = list.items.value.filter(online).length;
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

function actions(peer: Peer): RowAction[] {
    const admission = webhook.value.device_admission;
    return [
        ...admissions.map((a): RowAction => ({
            label: a.label, testid: a.testid, onSelect: () => admit(peer.id, a.state),
            hidden: !admission || a.state === peer.admission,
        })),
        { label: 'Ask webhook', testid: 'device-ask-webhook', onSelect: () => askWebhook(peer.id),
            hidden: !admission || !webhook.value.enabled || peer.admission !== Admission.Pending },
        { label: 'Reset key…', testid: 'device-reset-key', danger: true, onSelect: () => resetKey(peer.id) },
    ];
}

async function admit(id: string, admission: Admission): Promise<void> {
    if (admission === Admission.Rejected && !(await confirm({ title: 'Reject device', body: `Reject device ${id}? Nobody can connect to it.`, ok: 'Reject', danger: true }))) return;
    setPeerAdmission(id, admission)
        .then(() => reload())
        .catch((e) => toast.error(`Admission of ${id} not changed: ${e?.response?.status ?? e}`));
}

function askWebhook(id: string): void {
    askAdmissionWebhook(id)
        .then((result) => {
            toast.ok(`Webhook for ${id}: ${result}`);
            return reload(list.current.value);
        })
        .catch((e) => toast.error(`Webhook for ${id} not asked: ${e?.response?.status ?? e}`));
}

async function resetKey(id: string): Promise<void> {
    if (!(await confirm({ title: 'Reset key', body: `Reset the key of device ${id}? Its next registration sets a new key. Do this only while the device is set up again.`, ok: 'Reset key', danger: true }))) return;
    resetPeerKey(id)
        .then(() => toast.ok(`Key of ${id} reset.`))
        .catch((e) => toast.error(`Key of ${id} not reset: ${e?.response?.status ?? e}`));
}

onMounted(() => {
    reload(1);
    getAdmissionWebhook().then((info) => (webhook.value = info)).catch(() => undefined);
});
</script>
