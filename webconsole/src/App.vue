<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
  <router-view />
  <ToastHost />
  <ConfirmHost />
</template>
<script setup lang="ts">
import ToastHost from '@/ui/ToastHost.vue';
import ConfirmHost from '@/ui/ConfirmHost.vue';
</script>
