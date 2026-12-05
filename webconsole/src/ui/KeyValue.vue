<template>
  <section class="rounded border border-line bg-panel">
    <h2 class="border-b border-line px-3 py-1.5 text-[11px] font-medium uppercase tracking-wide text-muted">{{ title }}</h2>
    <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 px-3 py-2 text-xs">
      <template v-for="r in rows" :key="r.key">
        <dt class="text-muted">{{ r.label }}</dt>
        <dd class="min-w-0 break-words text-fg" :class="r.mono ? 'font-mono' : ''" :data-testid="`${testidPrefix}-${r.key}`" :title="r.title">
          <RouterLink v-if="r.to && r.value" :to="r.to" class="text-accent hover:underline">{{ r.value }}</RouterLink>
          <template v-else>{{ r.value || '—' }}</template>
        </dd>
      </template>
    </dl>
  </section>
</template>
<script setup lang="ts">
import type { RouteLocationRaw } from 'vue-router';
export interface KeyValueRow { key: string; label: string; value?: string | null; mono?: boolean; title?: string; to?: RouteLocationRaw }
withDefaults(defineProps<{ title: string; rows: KeyValueRow[]; testidPrefix?: string }>(), { testidPrefix: 'device-field' });
</script>
