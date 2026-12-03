<template>
  <div class="flex flex-col gap-1">
    <label v-if="label" :for="$props.for" class="text-xs font-medium text-muted">{{ label }}</label>
    <slot />
    <p v-if="error" class="text-xs text-danger">{{ error }}</p>
    <p v-else-if="help" class="text-xs text-muted">{{ help }}</p>
  </div>
</template>
<script setup lang="ts">
defineProps<{ label?: string; help?: string; error?: string; for?: string }>();
</script>
