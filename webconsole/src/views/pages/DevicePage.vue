<template><DeviceDetail :id="String(route.params.id)" :key="String(route.params.id)" /></template>
<script setup lang="ts">
import { useRoute } from 'vue-router';
import DeviceDetail from '@/components/DeviceDetail.vue';
const route = useRoute();
</script>
