<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <div class="relative flex min-h-screen items-center justify-center overflow-hidden bg-bg px-4 py-12 text-fg">
        <div class="pointer-events-none absolute inset-0 login-dots" aria-hidden="true"></div>
        <div class="pointer-events-none absolute inset-0 login-glow" aria-hidden="true"></div>
        <div class="relative grid w-full max-w-sm justify-items-center gap-4 rounded-md border border-line bg-panel px-6 py-7" data-testid="login-card">
            <img class="h-12 w-12" :src="$require('@/assets/crabamole.svg')" alt="" />
            <div class="text-center">
                <h1 class="text-lg font-semibold text-fg">Sign in</h1>
                <p class="mt-1 text-[13px] text-muted">Continue with your organization account.</p>
            </div>
            <p v-if="state === 'signing-in'" class="flex items-center gap-2 text-[13px]" data-testid="login-status">
                <span class="h-3.5 w-3.5 animate-spin rounded-full border-2 border-current border-t-transparent motion-reduce:animate-none" aria-hidden="true"></span>Signing in…
            </p>
            <p v-else-if="message" :class="['text-center text-[13px]', state === 'unavailable' ? 'text-muted' : 'text-danger']" data-testid="login-status">{{ message }}</p>
            <Button v-if="retry" variant="primary" size="md" class="w-full justify-center" data-testid="login-retry" @click="signIn">Try again</Button>
            <Button v-else-if="provider && state !== 'unavailable'" variant="primary" size="md" class="w-full justify-center" data-testid="login-button"
                :disabled="state === 'signing-in'" @click="signIn"><KeyIcon class="h-4 w-4" aria-hidden="true" />Login with OIDC</Button>
        </div>
        <span class="absolute bottom-3 left-4 text-xs text-muted">crabamole</span>
    </div>
</template>
<script setup lang="ts">
import { $require, generateUUIDBase64Encoded } from '@/utilities/viteHelper.js'
import { useUserStore } from '@/stores/sctgDeskStore';
import { useRouter } from 'vue-router';
import { takeRedirect } from '@/utilities/redirect';
import { computed, onMounted, ref } from 'vue';
import { LoginApi, Configuration } from '@/api';
import { basePath } from '@/utilities/api';
import Button from '@/ui/Button.vue';
import { KeyIcon } from '@heroicons/vue/20/solid';
import { randomVerifier, s256Challenge } from '@/utilities/pkce';

type State = 'idle' | 'signing-in' | 'expired' | 'failed' | 'unavailable';

const userStore = useUserStore();
const router = useRouter();

const state = ref<State>('idle');
/** The provider's RustDesk name (the `op` of the OIDC request); never shown. */
const provider = ref('');

const MESSAGES: Partial<Record<State, string>> = {
    expired: 'Your sign-in session expired.',
    failed: 'Sign-in failed.',
    unavailable: 'Sign-in is not available. Contact your administrator.',
};
const message = computed(() => MESSAGES[state.value] ?? '');
const retry = computed(() => (state.value === 'expired' || state.value === 'failed') && provider.value !== '');

/** Starts the OIDC sign-in with a fresh PKCE verifier and sends the browser to the provider. */
async function signIn() {
    const loginApi = new LoginApi(new Configuration({ basePath: basePath }));
    const verifier = randomVerifier();
    let codeChallenge: string;
    try {
        codeChallenge = await s256Challenge(verifier);
    } catch (error) {
        console.log(error);
        state.value = 'failed';
        return;
    }
    const oidcAuthRequest = {
        deviceInfo: {
            name: navigator.appName,
            os: navigator.platform,
            type: "oidc",
        },
        id: userStore.id,
        op: provider.value,
        uuid: userStore.uuid_base64,
        returnTo: window.location.origin + '/ui/login',
        codeChallenge: codeChallenge,
    }
    loginApi.oidcAuth(oidcAuthRequest).then((response) => {
        if (!response.data.url) {
            state.value = 'failed';
            return;
        }
        sessionStorage.setItem('oidc_id', userStore.id);
        sessionStorage.setItem('oidc_uuid', userStore.uuid_base64);
        sessionStorage.setItem('oidc_verifier', verifier);
        window.location.href = response.data.url;
    }).catch((error) => {
        console.log(error);
        state.value = 'failed';
    });
}

function handleOidcResult(result: string) {
    const id = sessionStorage.getItem('oidc_id');
    const uuid = sessionStorage.getItem('oidc_uuid');
    const verifier = sessionStorage.getItem('oidc_verifier');
    sessionStorage.removeItem('oidc_id');
    sessionStorage.removeItem('oidc_uuid');
    sessionStorage.removeItem('oidc_verifier');
    if (!id || !uuid || !verifier) {
        state.value = 'expired';
        return;
    }
    state.value = 'signing-in';
    const configuration = new Configuration({ basePath: basePath });
    const loginApi = new LoginApi(configuration);
    loginApi.oidcToken({ result, codeVerifier: verifier, id, uuid }).then((response) => {
        if (response.data.access_token !== undefined) {
            userStore.user = {
                name: response.data.user.name,
                admin: response.data.user.is_admin,
                email: response.data.user.email,
            };
            userStore.api_configuration = configuration;
            userStore.api_configuration.accessToken = response.data.access_token;
            const target = takeRedirect();
            if (target) router.replace(target); else router.replace({ name: 'dashboard' });
        } else {
            state.value = 'failed';
        }
    }).catch((error) => {
        console.log(error);
        state.value = 'failed';
    });
}

onMounted(() => {
    userStore.uuid_base64 = generateUUIDBase64Encoded();
    userStore.id = Math.random().toString(36).substring(2, 15);

    const params = new URLSearchParams(window.location.search);
    const oidcResult = params.get('result');
    const oidcError = params.get('error');
    if (oidcResult) {
        window.history.replaceState({}, '', window.location.pathname);
        handleOidcResult(oidcResult);
    } else if (oidcError) {
        window.history.replaceState({}, '', window.location.pathname);
        state.value = 'failed';
    }

    // Read even while signing in, so Try again works after a failed token exchange.
    new LoginApi(new Configuration({ basePath: basePath })).loginOptions().then((options) => {
        const first = options.data[0];
        if (first) provider.value = first.split("/")[1];
        else if (state.value === 'idle') state.value = 'unavailable';
    }).catch((error) => {
        console.log(error);
        if (state.value === 'idle') state.value = 'unavailable';
    });
})
</script>
<style scoped>
.login-dots {
    background-image: radial-gradient(rgb(var(--fg) / 0.08) 1px, transparent 1px);
    background-size: 18px 18px;
}
.login-glow {
    background: radial-gradient(420px 260px at 50% 50%, rgb(var(--accent) / 0.10), transparent 70%);
}
</style>