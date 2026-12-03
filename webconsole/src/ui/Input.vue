<template>
  <input v-model="model" v-bind="$attrs"
    class="h-7 rounded border border-line bg-bg px-2 text-[13px] text-fg placeholder:text-muted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent" />
</template>
<script setup lang="ts">
defineOptions({ inheritAttrs: false });
const model = defineModel<string | number>();
</script>
