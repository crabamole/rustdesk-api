<template>
  <button :type="type" :disabled="disabled || loading"
    :class="['inline-flex items-center gap-1.5 rounded font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent disabled:opacity-50 disabled:cursor-not-allowed',
      size === 'md' ? 'h-8 px-3 text-[13px]' : 'h-7 px-2.5 text-xs',
      {
        primary: 'bg-accent text-bg hover:bg-accent/85',
        secondary: 'border border-line bg-panel text-fg hover:bg-line',
        danger: 'border border-danger/50 text-danger hover:bg-danger-soft',
        ghost: 'text-muted hover:text-fg hover:bg-line',
      }[variant]]">
    <span v-if="loading" class="h-3 w-3 animate-spin rounded-full border-2 border-current border-t-transparent" aria-hidden="true" />
    <slot />
  </button>
</template>
<script setup lang="ts">
withDefaults(defineProps<{ variant?: 'primary' | 'secondary' | 'danger' | 'ghost'; size?: 'sm' | 'md'; disabled?: boolean; loading?: boolean; type?: 'button' | 'submit' }>(),
  { variant: 'secondary', size: 'sm', disabled: false, loading: false, type: 'button' });
</script>
