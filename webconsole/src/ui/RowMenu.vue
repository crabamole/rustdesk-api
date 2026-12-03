<template>
  <Menu as="div" class="relative inline-block text-left">
    <MenuButton :aria-label="label ?? 'Actions'" :data-testid="testid"
      class="rounded px-1.5 py-0.5 text-muted hover:bg-line hover:text-fg focus-visible:ring-2 focus-visible:ring-accent">
      <EllipsisHorizontalIcon class="h-4 w-4" />
    </MenuButton>
    <MenuItems class="absolute right-0 z-30 mt-1 min-w-44 rounded border border-line bg-panel py-1 shadow-lg focus:outline-none">
      <MenuItem v-for="it in items.filter((i) => !i.hidden)" :key="it.label" v-slot="{ active }">
        <button type="button" :data-testid="it.testid" @click="it.onSelect"
          :class="[active ? 'bg-line' : '', it.danger ? 'text-danger' : 'text-fg', 'block w-full px-3 py-1.5 text-left text-xs']">{{ it.label }}</button>
      </MenuItem>
    </MenuItems>
  </Menu>
</template>
<script setup lang="ts">
import { Menu, MenuButton, MenuItem, MenuItems } from '@headlessui/vue';
import { EllipsisHorizontalIcon } from '@heroicons/vue/20/solid';
export interface RowAction { label: string; onSelect: () => void; danger?: boolean; testid?: string; hidden?: boolean }
defineProps<{ items: RowAction[]; label?: string; testid?: string }>();
</script>
