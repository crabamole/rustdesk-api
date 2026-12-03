<template>
  <section class="rounded border border-line bg-panel p-4" :data-testid="testid">
    <h2 class="text-sm font-semibold">{{ title }}</h2>
    <p v-if="description" class="mt-1 max-w-[70ch] text-xs text-muted">{{ description }}</p>
    <div class="mt-3 flex flex-col gap-3"><slot /></div>
    <div v-if="$slots.footer" class="mt-4 flex flex-wrap items-center gap-2"><slot name="footer" /></div>
  </section>
</template>
<script setup lang="ts">
defineProps<{ title: string; description?: string; testid?: string }>();
</script>
