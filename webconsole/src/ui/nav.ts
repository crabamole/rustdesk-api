import { inject, provide, ref, type Ref } from 'vue';
export const navGroups = [
  { label: 'Overview', items: [{ name: 'Dashboard', to: '/ui/dashboard', route: 'dashboard' }] },
  { label: 'Devices', items: [
    { name: 'Devices', to: '/ui/devices', route: 'devices' },
    { name: 'Viewers', to: '/ui/viewers', route: 'viewers' },
  ] },
  { label: 'Activity', items: [{ name: 'Audit log', to: '/ui/audit', route: 'audit' }] },
  { label: 'People', items: [
    { name: 'Users', to: '/ui/users', route: 'users' },
    { name: 'Groups', to: '/ui/groups', route: 'groups' },
    { name: 'Address books', to: '/ui/address-books', route: 'address-books' },
  ] },
  { label: 'Settings', items: [
    { name: 'Device policy', to: '/ui/policy', route: 'policy' },
    { name: 'Audit settings', to: '/ui/audit-settings', route: 'audit-settings' },
  ] },
];
const KEY = Symbol('pageSummary');
export function providePageSummary(): Ref<string> { const s = ref(''); provide(KEY, s); return s; }
export function usePageSummary(): Ref<string> { return inject<Ref<string>>(KEY, ref('')); }
