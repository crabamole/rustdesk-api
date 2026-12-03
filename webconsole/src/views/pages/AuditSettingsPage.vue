<template>
  <p class="mb-3 text-xs text-muted">Settings for the audit logs: where they are sent and how long they are kept.</p>
  <div class="flex flex-col gap-3"><ExportCard /><RetentionCard /></div>
</template>
<script setup lang="ts">
import ExportCard from '@/components/ExportCard.vue';
import RetentionCard from '@/components/RetentionCard.vue';
</script>
