<template>
    <div class="flex min-h-screen items-center justify-center bg-bg px-4 py-12 text-fg">
        <div class="w-full max-w-sm rounded border border-line bg-panel p-6 text-center">
            <p class="text-5xl font-bold text-muted">403</p>
            <h1 class="mt-4 text-lg font-semibold text-fg">You are not an admin</h1>
            <p class="mt-2 text-sm text-muted">
                Signed in as {{ userStore.user?.name }}. This console is for administrators only.
            </p>
            <Button variant="primary" size="md" class="mt-6 w-full justify-center" @click="signOut">Sign out</Button>
        </div>
    </div>
</template>

<script setup lang="ts">
import { useRouter } from 'vue-router';
import { LoginApi } from '@/api';
import { useUserStore } from '@/stores/sctgDeskStore';
import Button from '@/ui/Button.vue';

const userStore = useUserStore();
const router = useRouter();

function signOut(): void {
    const loginApi = new LoginApi(userStore.api_configuration);
    // Leave the console even if the server call fails; the session then just expires.
    loginApi.logout({ id: userStore.user?.name ?? '', uuid: '' })
        .catch((error) => console.error(error))
        .finally(() => {
            userStore.user = null;
            userStore.api_configuration = null;
            router.push({ name: 'login' });
        });
}
</script>
