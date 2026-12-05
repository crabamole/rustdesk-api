<template>
  <nav aria-label="Main" class="flex h-full w-[200px] flex-col border-r border-line bg-panel px-2 py-3">
    <div class="mb-3 flex items-center gap-2 px-2">
      <img class="h-6 w-6" :src="logo" alt="" /><span class="text-sm font-semibold text-fg">crabamole</span>
    </div>
    <div v-for="g in navGroups" :key="g.label" class="mb-2">
      <div class="px-2 pb-1 text-[10px] font-medium uppercase tracking-wider text-muted" aria-hidden="true">{{ g.label }}</div>
      <RouterLink v-for="it in g.items" :key="it.to" :to="it.to" @click="emit('navigate')"
        class="block rounded px-2 py-1 text-[13px] text-muted hover:bg-line hover:text-fg"
        :class="route.path.startsWith(it.to + '/') ? '!bg-line !text-fg shadow-[inset_2px_0_0_rgb(var(--accent))]' : ''"
        active-class="!bg-line !text-fg shadow-[inset_2px_0_0_rgb(var(--accent))]">{{ it.name }}</RouterLink>
    </div>
    <div class="mt-auto px-2 pt-3 text-[11px] leading-4 text-muted">
      crabamole/rustdesk-api v{{ version }} ·
      <a class="underline hover:text-fg" href="https://github.com/crabamole/rustdesk-api">source</a> ·
      based on <a class="underline hover:text-fg" href="https://github.com/sctg-development/sctgdesk-api-server">sctgdesk-api-server</a> ·
      <a class="underline hover:text-fg" href="https://github.com/crabamole/rustdesk-api/blob/main/LICENSE.md">AGPL-3.0</a>
    </div>
  </nav>
</template>
<script setup lang="ts">
import { useRoute } from 'vue-router';
import { navGroups } from './nav';
const route = useRoute();
const logo = new URL('../assets/crabamole.svg', import.meta.url).href;
defineProps<{ version: string }>();
const emit = defineEmits<{ navigate: [] }>();
</script>
