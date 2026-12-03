<template>
  <Dialog :open="!!pending" :title="pending?.title ?? ''" @close="answer(false)">
    <p>{{ pending?.body }}</p>
    <template #footer>
      <Button data-testid="confirm-cancel" @click="answer(false)">Cancel</Button>
      <Button data-testid="confirm-ok" :variant="pending?.danger ? 'danger' : 'primary'" @click="answer(true)">{{ pending?.ok ?? 'OK' }}</Button>
    </template>
  </Dialog>
</template>
<script setup lang="ts">
import Dialog from './Dialog.vue';
import Button from './Button.vue';
import { pending } from './confirm';
function answer(v: boolean): void { const p = pending.value; pending.value = null; p?.resolve(v); }
</script>
