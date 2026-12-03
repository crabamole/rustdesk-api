<template>
  <div v-if="total > pageSize" class="mt-2 flex items-center justify-end gap-2 text-xs text-muted tabular">
    <span data-testid="pager-range">{{ from }}–{{ to }} of {{ total }}</span>
    <Button :disabled="current <= 1" @click="emit('go', current - 1)">Previous</Button>
    <Button :disabled="current >= pages" @click="emit('go', current + 1)">Next</Button>
  </div>
</template>
<script setup lang="ts">
import { computed } from 'vue';
import Button from './Button.vue';
const props = defineProps<{ current: number; total: number; pageSize: number }>();
const emit = defineEmits<{ go: [page: number] }>();
const pages = computed(() => Math.max(1, Math.ceil(props.total / props.pageSize)));
const from = computed(() => (props.current - 1) * props.pageSize + 1);
const to = computed(() => Math.min(props.total, props.current * props.pageSize));
</script>
