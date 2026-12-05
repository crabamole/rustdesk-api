<template>
  <div class="overflow-x-auto rounded border border-line">
    <table class="w-full border-collapse text-xs tabular" :data-testid="testid">
      <thead class="sticky top-0 bg-panel">
        <tr v-for="hg in table.getHeaderGroups()" :key="hg.id">
          <th v-for="h in hg.headers" :key="h.id"
            class="whitespace-nowrap border-b border-line px-2 py-1.5 text-left text-[11px] font-medium uppercase tracking-wide text-muted">
            <FlexRender v-if="!h.isPlaceholder" :header="h" />
          </th>
        </tr>
      </thead>
      <tbody>
        <tr v-if="loading"><td :colspan="cols" class="px-2 py-3 text-muted">Loading…</td></tr>
        <tr v-else-if="error"><td :colspan="cols" class="px-2 py-3 text-danger">{{ error }}</td></tr>
        <tr v-else-if="!rows.length"><td :colspan="cols" class="px-2 py-6 text-center text-muted">{{ empty }}</td></tr>
        <tr v-for="r in loading || error ? [] : table.getRowModel().rows" :key="r.id" :data-testid="rowTestid"
          :class="['border-b border-line/60 last:border-b-0 hover:bg-panel', clickable ? 'cursor-pointer' : '']"
          @click="clickable && emit('rowClick', r.original)">
          <td v-for="c in r.getVisibleCells()" :key="c.id" class="h-7 px-2 py-1 align-middle">
            <slot :name="`cell-${c.column.id}`" :row="r.original"><FlexRender :cell="c" /></slot>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
<script setup lang="ts" generic="T">
import { computed } from 'vue';
import { useTable, FlexRender } from '@tanstack/vue-table';
import { tableFeatures, type Col } from './table';
const props = defineProps<{ columns: Col<T>[]; rows: T[]; rowKey: (r: T) => string; loading?: boolean; error?: string; empty: string; testid?: string; rowTestid?: string; hidden?: string[]; clickable?: boolean }>();
const emit = defineEmits<{ rowClick: [row: T] }>();
const shown = computed(() => props.columns.filter((c) => !props.hidden?.includes(c.id as string)));
const table = useTable({
  features: tableFeatures,
  columns: shown,
  data: computed(() => props.rows),
  getRowId: (r: T) => props.rowKey(r),
  manualSorting: true,
});
const cols = computed(() => shown.value.length);
</script>
