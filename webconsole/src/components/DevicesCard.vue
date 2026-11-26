<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
        <!-- ====== Table Section Start -->
        <section class="bg-white dark:bg-dark">
          <div class="container mx-auto">
            <div class="flex flex-wrap -mx-4">
              <div class="w-full px-4">
                <input v-model="list.q.value" type="search" placeholder="Search ID or hostname"
                  class="mb-3 block w-full max-w-sm rounded-md border border-gray-300 p-2 text-sm" />
                <select v-if="webhook.device_admission" v-model="filter" data-testid="device-admission-filter"
                  class="mb-3 block w-full max-w-sm rounded-md border border-gray-300 p-2 text-sm">
                  <option :value="undefined">All devices</option>
                  <option :value="0">Pending</option>
                  <option :value="2">Rejected</option>
                </select>
                <p v-if="webhook.enabled" data-testid="admission-webhook" class="mb-3 text-sm">
                  Admission webhook: {{ webhook.url }} · public key
                  <ClipboardButton><code data-testid="admission-webhook-key">{{ webhook.public_key }}</code></ClipboardButton>
                </p>
                <div class="max-w-full overflow-x-auto lg:overflow-visible">
                  <table class="w-full table-auto text-sm">
                    <thead>
                      <tr class="border-b border-slate-200 bg-slate-100 text-left dark:border-dark-3 dark:bg-dark-2">
                        <th class="px-3 py-2 font-semibold">ID</th>
                        <th class="px-3 py-2 font-semibold">Hostname</th>
                        <th class="px-3 py-2 font-semibold">Status</th>
                        <th v-if="webhook.device_admission" class="px-3 py-2 font-semibold">Admission</th>
                        <th class="px-3 py-2 font-semibold">Desktop user</th>
                        <th class="px-3 py-2 font-semibold">OS</th>
                        <th class="px-3 py-2 font-semibold">IP</th>
                        <th></th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="peer in list.items.value" :key="peer.guid" class="border-b border-slate-200 dark:border-dark-3">
                        <td class="whitespace-nowrap px-3 py-2"><ClipboardButton>{{ peer.id }}</ClipboardButton></td>
                        <td class="px-3 py-2">{{ peer.info.hostname }}</td>
                        <td class="whitespace-nowrap px-3 py-2">
                          <span :class="['rounded-full px-2 py-0.5 text-xs', online(peer) ? 'bg-green-100 text-green-800' : 'bg-slate-100 text-slate-600']">
                            {{ online(peer) ? 'Online' : peer.status === 1 ? 'Offline' : 'Disabled' }}
                          </span>
                          <div v-if="!online(peer) && peer.last_online" class="text-xs text-slate-500">Last seen {{ shortTime(peer.last_online) }}</div>
                        </td>
                        <td v-if="webhook.device_admission" data-testid="device-admission" class="px-3 py-2">
                          <span :class="['rounded-full px-2 py-0.5 text-xs', admissionClass[peer.admission]]">{{ peer.admission }}</span>
                          <div v-if="peer.admission_webhook_result" data-testid="device-webhook-result" class="max-w-200-px truncate text-xs text-slate-500" :title="peer.admission_webhook_result">
                            Webhook: {{ peer.admission_webhook_result }}<template v-if="peer.admission_webhook_at">, {{ shortTime(peer.admission_webhook_at) }}</template>
                          </div>
                        </td>
                        <td class="px-3 py-2">{{ peer.info.username }}</td>
                        <td class="px-3 py-2">{{ peer.info.os }}</td>
                        <td class="whitespace-nowrap px-3 py-2">{{ peer.info.ip }}</td>
                        <td class="relative whitespace-nowrap px-3 py-2 text-right">
                          <button @click.stop="menu = menu === peer.guid ? '' : peer.guid" data-testid="device-actions"
                            class="rounded-md border border-slate-300 px-3 py-1 hover:bg-slate-100 dark:hover:bg-dark-3">Actions ▾</button>
                          <div v-if="menu === peer.guid" @click="menu = ''"
                            class="absolute right-3 z-10 mt-1 w-44 rounded-lg border border-slate-300 bg-white py-1 text-left shadow-lg dark:bg-dark-2">
                            <template v-if="webhook.device_admission">
                            <button v-for="a in admissions.filter((x) => x.state !== peer.admission)" :key="a.state" @click="admit(peer.id, a.state)" :data-testid="a.testid"
                              class="block w-full px-4 py-1.5 text-left hover:bg-slate-100 dark:hover:bg-dark-3">{{ a.label }}</button>
                            <button v-if="webhook.enabled && peer.admission === Admission.Pending" @click="askWebhook(peer.id)" data-testid="device-ask-webhook"
                              class="block w-full px-4 py-1.5 text-left hover:bg-slate-100 dark:hover:bg-dark-3">Ask webhook</button>
                            <hr class="my-1 border-slate-200" />
                            </template>
                            <button @click="resetKey(peer.id)" data-testid="device-reset-key"
                              class="block w-full px-4 py-1.5 text-left text-red-700 hover:bg-slate-100 dark:hover:bg-dark-3">Reset key…</button>
                          </div>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
                <ListPager :current="list.current.value" :total="list.total.value" :page-size="list.pageSize" @go="list.load" />
              </div>
            </div>
          </div>
        </section>
        <!-- ====== Table Section End -->
</template>
<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue';
import ClipboardButton from './ClipboardButton.vue';
import ListPager from './ListPager.vue';
import { askAdmissionWebhook, getAdmissionWebhook, listPeers, resetPeerKey, setPeerAdmission } from '@/utilities/api';
import { usePagedList } from '@/utilities/paged';
import { Admission, AdmissionWebhookInfo } from '@/api';

const filter = ref<number | undefined>(undefined);
const list = usePagedList((current, pageSize, q) => listPeers(current, pageSize, q, filter.value));
const admissions = [
    { state: Admission.Admitted, label: 'Admit', testid: 'device-admit' },
    { state: Admission.Rejected, label: 'Reject', testid: 'device-reject' },
    { state: Admission.Pending, label: 'Move to pending', testid: 'device-pending' },
];
const admissionClass: Record<string, string> = {
    [Admission.Admitted]: 'bg-blue-100 text-blue-800',
    [Admission.Pending]: 'bg-amber-100 text-amber-800',
    [Admission.Rejected]: 'bg-red-100 text-red-800',
};
const menu = ref('');
const closeMenu = () => (menu.value = '');

// Postgres text timestamps: "2026-11-22 08:50:12.707502+00".
function toTime(value: string): number {
    return Date.parse(value.replace(' ', 'T').replace(/([+-]\d\d)$/, '$1:00'));
}

// Devices send a heartbeat every 15 s.
function online(peer: { status: number; last_online: string }): boolean {
    const t = toTime(peer.last_online);
    return peer.status === 1 && !Number.isNaN(t) && Date.now() - t < 60_000;
}

function shortTime(value: string): string {
    const t = toTime(value);
    return Number.isNaN(t) ? value : new Date(t).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

const webhook = ref<AdmissionWebhookInfo>({ device_admission: false, enabled: false, url: '', public_key: '' });

watch(filter, () => list.load(1));

function admit(id: string, admission: Admission): void {
    if (admission === Admission.Rejected && !window.confirm(`Reject device ${id}? Nobody can connect to it.`)) return;
    setPeerAdmission(id, admission)
        .then(() => list.load())
        .catch((error) => window.alert(`Admission of ${id} not changed: ${error?.response?.status ?? error}`));
}

function askWebhook(id: string): void {
    askAdmissionWebhook(id)
        .then((result) => {
            window.alert(`Webhook for ${id}: ${result}`);
            return list.load(list.current.value);
        })
        .catch((error) => window.alert(`Webhook for ${id} not asked: ${error?.response?.status ?? error}`));
}

function resetKey(id: string): void {
    if (!window.confirm(`Reset the key of device ${id}? Its next registration sets a new key. Do this only while the device is set up again.`)) return;
    resetPeerKey(id)
        .then(() => window.alert(`Key of ${id} reset.`))
        .catch((error) => window.alert(`Key of ${id} not reset: ${error?.response?.status ?? error}`));
}

onMounted(() => {
    document.addEventListener('click', closeMenu);
    list.load(1);
    getAdmissionWebhook().then((info) => (webhook.value = info)).catch(() => undefined);
});

onUnmounted(() => document.removeEventListener('click', closeMenu));
</script>