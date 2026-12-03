<template>
  <TransitionRoot :show="open" as="template">
    <HDialog as="div" class="relative z-40" @close="emit('close')">
      <div class="fixed inset-0 bg-black/60" aria-hidden="true" />
      <div class="fixed inset-0 overflow-y-auto">
        <div class="flex min-h-full items-center justify-center p-4">
          <DialogPanel class="w-full max-w-lg rounded-md border border-line bg-panel p-4 text-fg shadow-xl">
            <DialogTitle as="h3" class="mb-3 text-sm font-semibold">{{ title }}</DialogTitle>
            <div class="text-[13px]"><slot /></div>
            <div v-if="$slots.footer" class="mt-4 flex justify-end gap-2"><slot name="footer" /></div>
          </DialogPanel>
        </div>
      </div>
    </HDialog>
  </TransitionRoot>
</template>
<script setup lang="ts">
import { Dialog as HDialog, DialogPanel, DialogTitle, TransitionRoot } from '@headlessui/vue';
defineProps<{ open: boolean; title: string }>();
const emit = defineEmits<{ close: [] }>();
</script>
