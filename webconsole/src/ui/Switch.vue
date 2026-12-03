<template>
  <SwitchGroup as="div" class="flex items-center gap-2">
    <HSwitch v-model="model" v-bind="$attrs"
      :class="[model ? 'bg-accent' : 'bg-line', 'relative inline-flex h-4 w-7 shrink-0 rounded-full transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent']">
      <span :class="[model ? 'translate-x-3.5' : 'translate-x-0.5', 'mt-0.5 inline-block h-3 w-3 rounded-full bg-fg transition-transform']" />
    </HSwitch>
    <SwitchLabel v-if="label" class="text-[13px]">{{ label }}</SwitchLabel>
  </SwitchGroup>
</template>
<script setup lang="ts">
import { Switch as HSwitch, SwitchGroup, SwitchLabel } from '@headlessui/vue';
defineOptions({ inheritAttrs: false });
defineProps<{ label?: string }>();
const model = defineModel<boolean>({ default: false });
</script>
