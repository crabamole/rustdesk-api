<!--
Machines whose RustDesk client logged in but never registered: they can connect out, not be controlled.
-->
<template>
  <section id="viewers" class="flex flex-col gap-3">
    <p class="text-xs text-muted">
      Machines that signed in to connect to devices but cannot be controlled themselves.
    </p>
    <DataTable :columns="columns" :rows="viewers" :row-key="(v: ViewerDevice) => v.id + v.last_login" :loading="loading" :error="error"
      empty="No viewers" testid="viewers-table">
      <template #cell-hostname="{ row }">{{ row.hostname }}</template>
      <template #cell-id="{ row }"><span class="font-mono">{{ row.id }}</span></template>
      <template #cell-os="{ row }">{{ row.os }}</template>
      <template #cell-user="{ row }">{{ row.user }}</template>
      <template #cell-login="{ row }"><span class="font-mono">{{ row.login_ip }}</span></template>
      <template #cell-seen="{ row }">{{ formatTime(row.last_seen) }}</template>
    </DataTable>
    <Pager :current="current" :total="total" :page-size="PAGE_SIZE" @go="load" />
  </section>
</template>
<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { PeerApi, ViewerDevice } from '@/api';
import { useUserStore } from '@/stores/sctgDeskStore';
import DataTable from '@/ui/DataTable.vue';
import Pager from '@/ui/Pager.vue';
import { usePageSummary } from '@/ui/nav';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { formatTime } from '@/utilities/audit';

const PAGE_SIZE = 20;
const userStore = useUserStore();
const summary = usePageSummary();
const viewers = ref([] as ViewerDevice[]);
const total = ref(0);
const current = ref(1);
const loading = ref(true);
const error = ref('');

const h = createColumnHelper<typeof tableFeatures, ViewerDevice>();
const columns: Col<ViewerDevice>[] = [
  h.display({ id: 'hostname', header: 'Hostname' }),
  h.display({ id: 'id', header: 'ID' }),
  h.display({ id: 'os', header: 'OS' }),
  h.display({ id: 'user', header: 'User' }),
  h.display({ id: 'login', header: 'Login address' }),
  h.display({ id: 'seen', header: 'Last seen' }),
];

function load(page: number) {
  new PeerApi(userStore.api_configuration).viewers(page, PAGE_SIZE).then((response) => {
    viewers.value = response.data.data;
    total.value = response.data.total;
    current.value = page;
    summary.value = `${total.value}`;
    error.value = '';
  }).catch((e) => {
    error.value = `Viewers not loaded: ${e?.response?.status ?? e}`;
  }).finally(() => { loading.value = false; });
}

onMounted(() => load(1));
</script>
