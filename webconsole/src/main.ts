/*!
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
*/
import { createApp } from 'vue'
import App from '@/App.vue'
import { createWebHistory, createRouter, RouteRecordRaw, NavigationGuardNext } from "vue-router"
import { createPinia } from 'pinia'
import { rememberRedirect } from '@/utilities/redirect';
import { useUserStore } from '@/stores/sctgDeskStore';
import '@/index.scss'
import { applyStoredTheme } from '@/ui/theme'
import { RouteLocationNormalized } from 'vue-router'
import { useVersionsStore } from '@/stores/versionsStore';

/**
 * The routes of the application.
 */
const routes = [
    {
        path: "/ui/login",
        component: () => import("@/views/LoginPage.vue"),
        name: 'login',
    },
    {
        path: "/ui/forbidden",
        component: () => import("@/views/ForbiddenPage.vue"),
        name: 'forbidden',
    },
    {
        path: '/ui',
        component: () => import('@/ui/AppShell.vue'),
        children: [
            { path: 'dashboard', name: 'dashboard', component: () => import('@/views/pages/DashboardPage.vue') },
            { path: 'devices', name: 'devices', component: () => import('@/views/pages/DevicesPage.vue') },
            { path: 'devices/:id', name: 'device', component: () => import('@/views/pages/DevicePage.vue') },
            { path: 'viewers', name: 'viewers', component: () => import('@/views/pages/ViewersPage.vue') },
            { path: 'audit', name: 'audit', component: () => import('@/views/pages/AuditPage.vue') },
            { path: 'audit/conn/:guid', name: 'audit-conn', component: () => import('@/views/pages/AuditConnPage.vue') },
            { path: 'users', name: 'users', component: () => import('@/views/pages/UsersPage.vue') },
            { path: 'groups', name: 'groups', component: () => import('@/views/pages/GroupsPage.vue') },
            { path: 'address-books', name: 'address-books', component: () => import('@/views/pages/AddressBooksPage.vue') },
            { path: 'policy', name: 'policy', component: () => import('@/views/pages/PolicyPage.vue') },
            { path: 'audit-settings', name: 'audit-settings', component: () => import('@/views/pages/AuditSettingsPage.vue') },
            { path: 'index', redirect: '/ui/dashboard' },
            { path: '', redirect: '/ui/dashboard' },
        ],
    },
    {
        path: "/:pathMatch(.*)*",
        name: 'default',
        redirect: "/ui/login"
    },
] as RouteRecordRaw[]


const router = createRouter({
    /**
     * Determines the scroll behavior for a given route.
     *
     * @param {RouteLocationNormalized} to - The route object containing information about the destination route.
     * @return {{ el: string } | undefined}- A promise that resolves to an object with the element to scroll to, or undefined if no hash is present in the route.
     */
    scrollBehavior(to: RouteLocationNormalized): { el: string } | undefined {
        if (to.hash) {
            return {
                el: to.hash,
            }
        }
    },
    history: createWebHistory(),
    routes,
});

/**
 * The navigation guard for the application.
 */
router.beforeEach((to: RouteLocationNormalized, from: RouteLocationNormalized, next: NavigationGuardNext) => {
    const store = useUserStore();
    if (to.name !== 'login' && !store.user && !store.api_configuration) {
        rememberRedirect(to.fullPath);
        next({ name: 'login' });
    } else if (store.user && !store.user.admin && to.name !== 'login' && to.name !== 'forbidden') {
        // The admin API refuses non-admins anyway; show why instead of pages that fail.
        next({ name: 'forbidden' });
    } else {
        next();
    }
});

/**
 * The Pinia store for the application.
 */
const pinia = createPinia()

/**
 * The application instance.
 */
applyStoredTheme()
createApp(App).use(router)
    .use(pinia)
    .mount('#app')

/**
 * Fetches the versions into the main pinia store.
 */
useVersionsStore().fetchVersions();