<template>
  <div class="mb-2 flex flex-wrap items-center gap-2">
    <div class="flex min-w-0 flex-1 flex-wrap items-center gap-2"><slot /></div>
    <div class="flex items-center gap-2"><slot name="actions" /></div>
  </div>
</template>
