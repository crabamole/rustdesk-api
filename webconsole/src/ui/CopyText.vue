<template>
  <span class="inline-flex items-center gap-1 font-mono text-xs">
    <span class="break-all" :data-testid="testid">{{ value }}</span>
    <button type="button" data-testid="copy" :aria-label="`Copy ${value}`"
      class="rounded p-0.5 text-muted hover:text-fg focus-visible:ring-2 focus-visible:ring-accent" @click="copy">
      <CheckIcon v-if="done" class="h-3.5 w-3.5 text-ok" />
      <ClipboardDocumentIcon v-else class="h-3.5 w-3.5" />
    </button>
  </span>
</template>
<script setup lang="ts">
import { ref } from 'vue';
import { CheckIcon, ClipboardDocumentIcon } from '@heroicons/vue/20/solid';
const props = defineProps<{ value: string; testid?: string }>();
const done = ref(false);
async function copy(): Promise<void> {
  try { await navigator.clipboard.writeText(props.value); } catch { return; }
  done.value = true;
  setTimeout(() => { done.value = false; }, 1200);
}
</script>
