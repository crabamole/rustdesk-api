<template><ConnectionDetail :guid="String(route.params.guid)" :key="String(route.params.guid)" /></template>
<script setup lang="ts">
import { useRoute } from 'vue-router';
import ConnectionDetail from '@/components/ConnectionDetail.vue';
const route = useRoute();
</script>
