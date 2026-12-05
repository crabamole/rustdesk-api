<template>
  <select v-model="model" v-bind="$attrs"
    class="h-7 rounded border border-line bg-bg py-0 pl-2 pr-7 text-[13px] text-fg focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent">
    <slot />
  </select>
</template>
<script setup lang="ts">
defineOptions({ inheritAttrs: false });
const model = defineModel<string | number | boolean>();
</script>
