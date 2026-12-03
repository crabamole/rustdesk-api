<template>
  <div class="flex h-screen overflow-hidden bg-bg text-fg">
    <aside class="hidden md:block"><SideNav :version="version" /></aside>
    <div v-if="drawer" class="fixed inset-0 z-40 md:hidden">
      <div class="absolute inset-0 bg-black/60" @click="drawer = false" />
      <aside class="absolute inset-y-0 left-0"><SideNav :version="version" @navigate="drawer = false" /></aside>
    </div>
    <div class="flex min-w-0 flex-1 flex-col">
      <TopBar :title="title" :summary="summary" :name="user.name" :email="user.email" :avatar="user.avatar" @menu="drawer = true" @signout="signOut" />
      <main class="min-w-0 flex-1 overflow-auto p-3"><router-view /></main>
    </div>
  </div>
</template>
<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import SideNav from './SideNav.vue';
import TopBar from './TopBar.vue';
import { navGroups, providePageSummary } from './nav';
import { useToast } from './toast';
import { useUserStore } from '@/stores/sctgDeskStore';
import { generateAvatar } from '@/utilities/avatar';
import { LoginApi } from '@/api';
import { useVersionsStore } from '@/stores/versionsStore';
const store = useUserStore();
const route = useRoute();
const router = useRouter();
const toast = useToast();
const drawer = ref(false);
const summary = providePageSummary();
watch(() => route.name, () => { summary.value = ''; });
const title = computed(() => navGroups.flatMap((g) => g.items).find((i) => i.route === route.name)?.name ?? '');
const user = { name: store.user?.name ?? 'Unknown', email: store.user?.email ?? '', avatar: generateAvatar(store.user?.name) };
const versions = useVersionsStore();
const version = computed(() => versions.serverVersion ?? '');
function signOut(): void {
  new LoginApi(store.api_configuration).logout({ id: store.user.name, uuid: '' })
    .then(() => { store.user = null; store.api_configuration = null; router.push({ name: 'login' }); })
    .catch(() => toast.error('Sign out failed. Try again.'));
}
</script>
