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
          <StatusDot :tone="isOnline(row.last_online) ? 'ok' : 'idle'" />
          {{ isOnline(row.last_online) ? 'Online' : 'Offline' }}
        </span>
        <div v-if="!isOnline(row.last_online) && row.last_online" class="whitespace-nowrap text-muted">Last seen {{ shortTime(row.last_online) }}</div>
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
import { usePageSummary } from '@/ui/nav';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { getAdmissionWebhook, listPeers } from '@/utilities/api';
import { admissionTone, isOnline, shortTime } from '@/utilities/devices';
import { useDeviceActions } from '@/utilities/deviceActions';
import { usePagedList } from '@/utilities/paged';
import { Admission, AdmissionWebhookInfo, Peer } from '@/api';

const summary = usePageSummary();
const filter = ref<number | undefined>(undefined);
const list = usePagedList((current, pageSize, q) => listPeers(current, pageSize, q, filter.value));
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
    h.display({ id: 'ip', header: 'IP' }),
    h.display({ id: 'actions', header: '' }),
]);

watch(filter, () => reload(1));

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
