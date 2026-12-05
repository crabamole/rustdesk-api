<template>
  <section class="flex flex-col gap-2" data-testid="device-activity">
    <div class="flex items-center justify-between">
      <h2 class="text-[11px] font-medium uppercase tracking-wide text-muted">Recent activity</h2>
      <RouterLink :to="{ name: 'audit', query: { kind: tab, device: id } }" class="text-xs text-accent hover:underline"
        data-testid="device-open-audit">Open in Audit log →</RouterLink>
    </div>
    <div class="flex gap-1">
      <Button v-for="t in TABS" :key="t.key" size="sm" :variant="tab === t.key ? 'secondary' : 'ghost'"
        :data-testid="`device-activity-tab-${t.key}`" @click="tab = t.key">{{ t.label }}</Button>
    </div>
    <DataTable :columns="COLUMNS[tab]" :rows="rows" :row-key="(r: any) => String(r.guid ?? r.id ?? r.created_at)" :loading="loading"
      :error="error" :clickable="tab === 'conn'" @row-click="(r: any) => tab === 'conn' && router.push({ name: 'audit-conn', params: { guid: r.guid } })" :empty="`No ${TABS.find((t) => t.key === tab)?.label.toLowerCase()} for this device`" row-testid="device-activity-row">
      <template #cell-time="{ row }"><span class="whitespace-nowrap">{{ formatTime(row.created_at) }}</span></template>
      <template #cell-viewer="{ row }"><span v-if="row.peer_id" class="font-mono text-fg">{{ row.peer_id }}</span> <span class="text-muted">{{ row.peer_name }}</span></template>
      <template #cell-user="{ row }">{{ row.user }}</template>
      <template #cell-ip="{ row }"><span class="font-mono">{{ row.ip }}</span></template>
      <template #cell-type="{ row }">{{ connTypeLabel(row.conn_type) }}</template>
      <template #cell-direction="{ row }">{{ fileDirectionLabel(row.type) }}</template>
      <template #cell-path="{ row }">{{ row.path }}</template>
      <template #cell-alarm-type="{ row }">{{ alarmLabel(row.typ) }}</template>
    </DataTable>
  </section>
</template>
<script setup lang="ts">
import { ref, watch } from 'vue';
import { useRouter } from 'vue-router';
import { AuditApi } from '@/api';
import Button from '@/ui/Button.vue';
import DataTable from '@/ui/DataTable.vue';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { useUserStore } from '@/stores/sctgDeskStore';
import { alarmLabel, connTypeLabel, fileDirectionLabel, formatTime } from '@/utilities/audit';

const props = defineProps<{ id: string }>();
const router = useRouter();
const TABS = [{ key: 'conn', label: 'Connections' }, { key: 'file', label: 'Files' }, { key: 'alarm', label: 'Alarms' }] as const;
type Tab = (typeof TABS)[number]['key'];
const h = createColumnHelper<typeof tableFeatures, any>();
const col = (id: string, header: string): Col<any> => h.display({ id, header });
const COLUMNS: Record<Tab, Col<any>[]> = {
    conn: [col('time', 'Start'), col('viewer', 'Viewer'), col('user', 'User'), col('type', 'Type'), col('ip', 'Address')],
    file: [col('time', 'Time'), col('viewer', 'Viewer'), col('user', 'User'), col('direction', 'Direction'), col('path', 'Path')],
    alarm: [col('time', 'Time'), col('user', 'User'), col('alarm-type', 'Type')],
};
const tab = ref<Tab>('conn');
const rows = ref<any[]>([]);
const loading = ref(true);
const error = ref('');
let request = 0;

function load(): void {
    const id = ++request;
    loading.value = true;
    const api = new AuditApi(useUserStore().api_configuration);
    const call = tab.value === 'conn' ? api.auditsConn(1, 5, undefined, props.id)
        : tab.value === 'file' ? api.auditsFile(1, 5, undefined, props.id)
        : api.auditsAlarm(1, 5, undefined, props.id);
    call.then((r) => { if (id === request) { rows.value = r.data.data; error.value = ''; } })
        .catch((e) => { if (id === request) error.value = `Not loaded: ${e?.response?.status ?? e}`; })
        .finally(() => { if (id === request) loading.value = false; });
}
watch(tab, load, { immediate: true });
defineExpose({ load });
</script>
