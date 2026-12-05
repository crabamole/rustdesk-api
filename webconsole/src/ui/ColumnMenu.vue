<template>
  <Popover class="relative">
    <PopoverButton :data-testid="testid" class="h-7 rounded border border-line bg-panel px-2 text-xs text-fg hover:bg-line focus-visible:ring-2 focus-visible:ring-accent">Columns</PopoverButton>
    <PopoverPanel class="absolute right-0 z-30 mt-1 min-w-40 rounded border border-line bg-panel py-1 shadow-lg">
      <label v-for="c in columns" :key="c.id" class="flex cursor-pointer items-center gap-2 px-3 py-1 text-xs text-fg hover:bg-line">
        <input type="checkbox" :checked="!hidden.includes(c.id)" :data-testid="`${testid}-${c.id}`" class="accent-[rgb(var(--accent))]"
          @change="toggle(c.id)" />
        {{ c.label }}
      </label>
    </PopoverPanel>
  </Popover>
</template>
<script setup lang="ts">
import { Popover, PopoverButton, PopoverPanel } from '@headlessui/vue';
const props = defineProps<{ columns: { id: string; label: string }[]; hidden: string[]; testid?: string }>();
const emit = defineEmits<{ 'update:hidden': [hidden: string[]] }>();
function toggle(id: string): void {
  emit('update:hidden', props.hidden.includes(id) ? props.hidden.filter((h) => h !== id) : [...props.hidden, id]);
}
</script>
