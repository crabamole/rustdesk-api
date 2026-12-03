<!-- aria-live, not role=status: the page already has its own role=status regions -->
<template>
  <div aria-live="polite" class="pointer-events-none fixed bottom-4 right-4 z-50 flex flex-col gap-2" data-testid="toasts">
    <div v-for="t in toasts" :key="t.id" data-testid="toast"
      :class="['pointer-events-auto max-w-sm rounded border px-3 py-2 text-[13px] shadow-lg bg-panel',
        t.tone === 'ok' ? 'border-ok/40 text-fg' : 'border-danger/60 text-danger']">{{ t.text }}</div>
  </div>
</template>
<script setup lang="ts">
import { toasts } from './toast';
</script>
