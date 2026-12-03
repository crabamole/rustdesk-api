<template>
  <span :class="['inline-block h-2 w-2 shrink-0 rounded-full', { ok: 'bg-ok', warn: 'bg-warn', danger: 'bg-danger', idle: 'bg-idle' }[tone]]" aria-hidden="true" />
</template>
<script setup lang="ts">
defineProps<{ tone: 'ok' | 'warn' | 'danger' | 'idle' }>();
</script>
