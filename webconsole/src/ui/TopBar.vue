<template>
  <header class="flex h-11 items-center gap-3 border-b border-line bg-bg px-3">
    <button class="rounded p-1 text-muted hover:text-fg md:hidden" aria-label="Open menu" @click="emit('menu')"><Bars3Icon class="h-5 w-5" /></button>
    <h1 class="text-sm font-semibold text-fg">{{ title }}</h1>
    <span v-if="summary" class="text-xs text-muted tabular" data-testid="page-summary">{{ summary }}</span>
    <div class="ml-auto flex items-center gap-1">
      <button class="rounded p-1 text-muted hover:text-fg" :aria-label="`Theme: ${mode}`" data-testid="theme-toggle" @click="cycle">
        <MoonIcon v-if="mode === 'dark'" class="h-4 w-4" /><SunIcon v-else-if="mode === 'light'" class="h-4 w-4" /><ComputerDesktopIcon v-else class="h-4 w-4" />
      </button>
      <Menu as="div" class="relative">
        <MenuButton class="flex items-center gap-2 rounded px-1.5 py-1 text-xs text-muted hover:text-fg">
          <img class="h-6 w-6 rounded-full" :src="avatar" alt="" /><span class="hidden sm:inline">{{ name }}</span>
        </MenuButton>
        <MenuItems class="absolute right-0 z-30 mt-1 w-56 rounded border border-line bg-panel py-1 shadow-lg focus:outline-none">
          <div class="px-3 py-1.5 text-xs text-muted">{{ name }}<br />{{ email }}<br /><Badge tone="accent">Admin</Badge></div>
          <MenuItem v-slot="{ active }"><button :class="[active ? 'bg-line' : '', 'block w-full px-3 py-1.5 text-left text-xs text-fg']" @click="emit('signout')">Sign out</button></MenuItem>
        </MenuItems>
      </Menu>
    </div>
  </header>
</template>
<script setup lang="ts">
import { Menu, MenuButton, MenuItem, MenuItems } from '@headlessui/vue';
import { Bars3Icon, MoonIcon, SunIcon, ComputerDesktopIcon } from '@heroicons/vue/20/solid';
import Badge from './Badge.vue';
import { useTheme } from './theme';
defineProps<{ title: string; summary: string; name: string; email: string; avatar: string }>();
const emit = defineEmits<{ menu: []; signout: [] }>();
const { mode, cycle } = useTheme();
</script>
