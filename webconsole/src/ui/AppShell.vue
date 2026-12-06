<template>
  <div class="flex h-screen overflow-hidden bg-bg text-fg">
    <aside class="hidden md:block"><SideNav :version="version" /></aside>
    <TransitionRoot :show="drawer" as="template">
      <HDialog as="div" class="relative z-40 md:hidden" @close="drawer = false">
        <div class="fixed inset-0 bg-bg/70" aria-hidden="true" />
        <DialogPanel class="fixed inset-y-0 left-0 outline-none" data-testid="nav-drawer"><SideNav :version="version" @navigate="drawer = false" /></DialogPanel>
      </HDialog>
    </TransitionRoot>
    <div class="flex min-w-0 flex-1 flex-col">
      <TopBar :title="title" :summary="summary" :name="user.name" :email="user.email" :avatar="user.avatar" @menu="drawer = true" @signout="signOut" />
      <main class="min-w-0 flex-1 overflow-auto p-3"><router-view /></main>
    </div>
  </div>
</template>
<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import { Dialog as HDialog, DialogPanel, TransitionRoot } from '@headlessui/vue';
import { useRoute, useRouter } from 'vue-router';
import SideNav from './SideNav.vue';
import TopBar from './TopBar.vue';
import { navGroups, providePageSummary, providePageTitle } from './nav';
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
const pageTitle = providePageTitle();
const wide = window.matchMedia('(min-width: 768px)');
const closeOnWide = (): void => { if (wide.matches) drawer.value = false; };
onMounted(() => { wide.addEventListener('change', closeOnWide); versions.fetchVersions(); });
onUnmounted(() => wide.removeEventListener('change', closeOnWide));
watch(() => route.name, () => { summary.value = ''; pageTitle.value = ''; drawer.value = false; });
const title = computed(() => pageTitle.value || navGroups.flatMap((g) => g.items).find((i) => i.route === route.name)?.name || '');
const user = { name: store.user?.name ?? 'Unknown', email: store.user?.email ?? '', avatar: generateAvatar(store.user?.name) };
const versions = useVersionsStore();
const version = computed(() => versions.serverVersion ?? '');
function signOut(): void {
  const api = new LoginApi(store.api_configuration);
  const leave = (): void => { store.user = null; store.api_configuration = null; router.push({ name: 'login' }); };
  api.logout({ id: store.user.name, uuid: '' })
    .then(leave)
    .catch(() => { leave(); toast.error('Signed out here. The server did not confirm the sign-out.'); });
}
</script>
