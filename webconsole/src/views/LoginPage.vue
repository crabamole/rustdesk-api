<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <div class="flex min-h-screen items-center justify-center bg-bg px-4 py-12 text-fg">
        <div class="w-full max-w-sm rounded border border-line bg-panel p-6">
            <img class="mx-auto h-10 w-auto" :src="$require('@/assets/crabamole.svg')" alt="crabamole" />
            <h1 class="mt-6 text-center text-lg font-semibold text-fg">rustdesk-api v{{ serverVersion }}</h1>
            <p id="loginResult" class="mt-4 text-center text-sm text-danger"></p>
            <div class="mt-4 flex flex-col gap-2">
                <Button v-for="oauthprovider in oauthproviders" :key="oauthprovider.name" variant="primary" size="md"
                    class="w-full justify-center" @click="oidcAuth_step1(oauthprovider)">Sign in with {{ capitalizeFirstLetter(oauthprovider.name) }}</Button>
            </div>
        </div>
    </div>
</template>
<script setup lang="ts">
import { $require, generateUUIDBase64Encoded } from '@/utilities/viteHelper.js'
import { useUserStore } from '@/stores/sctgDeskStore';
import { useRouter } from 'vue-router';
import { takeRedirect } from '@/utilities/redirect';
import { onMounted, ref } from 'vue';
import { LoginApi, Configuration } from '@/api';
import { useVersionsStore } from '@/stores/versionsStore';
import { basePath } from '@/utilities/api';
import Button from '@/ui/Button.vue';
import { randomVerifier, s256Challenge } from '@/utilities/pkce';

const serverVersion = ref("");

const userStore = useUserStore();
const router = useRouter();

type OauthProvider = {
    name: string;
    rustdesk_name: string;
};

const oauthproviders = ref([] as OauthProvider[]);

/**
 * Sets the inner text of the element with the ID "loginResult" to the specified message.
 *
 * @param {string} message - The message to be displayed.
 * @return {void} This function does not return a value.
 */
function setLoginResult(message: string): void {
    document.getElementById("loginResult").innerText = message;
}

/**
 * Performs the first step of the OIDC authentication process.
 *
 * @param {OauthProvider} provider - The OauthProvider object representing the chosen provider.
 * @return {Promise<void>} - A promise that resolves when the authentication process is complete.
 */
async function oidcAuth_step1(provider: OauthProvider) {
    const configuration = new Configuration({
        basePath: basePath,
    });
    const loginApi = new LoginApi(configuration);
    const verifier = randomVerifier();
    let codeChallenge: string;
    try {
        codeChallenge = await s256Challenge(verifier);
    } catch (error) {
        console.log(error);
        setLoginResult("OIDC authentication failed");
        return;
    }
    const oidcAuthRequest = {
        deviceInfo: {
            name: navigator.appName,
            os: navigator.platform,
            type: "oidc",
        },
        id: userStore.id,
        op: provider.rustdesk_name,
        uuid: userStore.uuid_base64,
        returnTo: window.location.origin + '/ui/login',
        codeChallenge: codeChallenge,
    }
    loginApi.oidcAuth(oidcAuthRequest).then((response) => {
        if (!response.data.url) {
            setLoginResult("OIDC provider not configured");
            return;
        }
        sessionStorage.setItem('oidc_id', userStore.id);
        sessionStorage.setItem('oidc_uuid', userStore.uuid_base64);
        sessionStorage.setItem('oidc_verifier', verifier);
        window.location.href = response.data.url;
    }).catch((error) => {
        console.log(error);
        setLoginResult("OIDC authentication failed");
    });
}

function handleOidcResult(result: string) {
    const id = sessionStorage.getItem('oidc_id');
    const uuid = sessionStorage.getItem('oidc_uuid');
    sessionStorage.removeItem('oidc_id');
    const verifier = sessionStorage.getItem('oidc_verifier');
    sessionStorage.removeItem('oidc_uuid');
    sessionStorage.removeItem('oidc_verifier');
    if (!id || !uuid || !verifier) {
        setLoginResult("OIDC session expired, please try again");
        return;
    }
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
            setLoginResult("OIDC login failed");
        }
    }).catch((error) => {
        console.log(error);
        setLoginResult("OIDC login failed");
    });
}

/**
 * Capitalizes the first letter of a given string.
 *
 * @param {string} string - The string to capitalize.
 * @return {string} The capitalized string.
 */
function capitalizeFirstLetter(string: string): string {
    return string.charAt(0).toUpperCase() + string.slice(1);
}

onMounted(() => {
    useVersionsStore().fetchVersions().then(() => {
        serverVersion.value = useVersionsStore().serverVersion;
    })
    userStore.uuid_base64 = generateUUIDBase64Encoded();
    userStore.id = Math.random().toString(36).substring(2, 15);

    const params = new URLSearchParams(window.location.search);
    const oidcResult = params.get('result');
    const oidcError = params.get('error');
    if (oidcResult) {
        window.history.replaceState({}, '', window.location.pathname);
        handleOidcResult(oidcResult);
        return;
    }
    if (oidcError) {
        window.history.replaceState({}, '', window.location.pathname);
        setLoginResult("OIDC login failed");
    }

    const configuration = new Configuration({
        basePath: basePath,
    });
    const loginApi = new LoginApi(configuration);
    loginApi.loginOptions().then((_providers) => {
        for (const _provider of _providers.data) {
            oauthproviders.value.push({
                name: _provider.split("/")[1],
                rustdesk_name: _provider.split("/")[1]
            });
        }
    }).catch((error) => {
        console.log(error);
    });
})
</script>