<template>
  <span :class="['inline-flex items-center rounded px-1.5 py-px text-[11px] font-medium leading-4',
    { ok: 'bg-ok-soft text-ok', warn: 'bg-warn-soft text-warn', danger: 'bg-danger-soft text-danger', idle: 'bg-line text-muted', accent: 'bg-accent-soft text-accent' }[tone]]"><slot /></span>
</template>
<script setup lang="ts">
withDefaults(defineProps<{ tone?: 'ok' | 'warn' | 'danger' | 'idle' | 'accent' }>(), { tone: 'idle' });
</script>
