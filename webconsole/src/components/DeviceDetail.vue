<template>
  <div v-if="notFound" class="flex flex-col items-start gap-2 py-6" data-testid="device-not-found">
    <p class="text-sm text-fg">Device {{ id }} not found.</p>
    <a href="#" class="text-xs text-accent hover:underline" @click.prevent="goBack">← Devices</a>
  </div>
  <div v-else-if="error" class="flex items-center gap-3 py-6">
    <p class="text-sm text-danger">{{ error }}</p>
    <Button size="sm" variant="secondary" @click="load">Retry</Button>
  </div>
  <div v-else-if="device" class="flex flex-col gap-3" data-testid="device-page">
    <header class="flex flex-wrap items-center gap-x-3 gap-y-2">
      <a href="#" class="text-xs text-accent hover:underline" @click.prevent="goBack">← Devices</a>
      <span class="text-sm font-semibold text-fg">{{ device.info.hostname || device.id }}</span>
      <CopyText :value="device.id" testid="device-id" />
      <span class="inline-flex items-center gap-1.5 text-xs">
        <StatusDot :tone="isOnline(device.last_online) ? 'ok' : 'idle'" />{{ isOnline(device.last_online) ? 'Online' : 'Offline' }}
      </span>
      <Badge v-if="device.status === 0" tone="danger" data-testid="device-disabled">Disabled</Badge>
      <div class="ml-auto flex items-center gap-1">
        <Button v-for="a in admissionActions(device).filter((x) => !x.hidden)" :key="a.label" size="sm"
          :variant="a.label === 'Reject' ? 'danger' : 'secondary'" :data-testid="a.testid" @click="a.onSelect">{{ a.label }}</Button>
        <RowMenu :items="moreActions(device)" testid="device-more" />
      </div>
    </header>
    <div class="grid gap-3 md:grid-cols-2">
      <KeyValue title="Identity" :rows="identity" />
      <div class="flex flex-col gap-3">
        <KeyValue title="Admission" :rows="admission" />
        <KeyValue title="Access" :rows="access" />
      </div>
    </div>
    <DeviceActivity ref="activity" :id="device.id" />
  </div>
  <p v-else class="py-6 text-xs text-muted">Loading…</p>
</template>
<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import { useRouter } from 'vue-router';
import { type AdmissionWebhookInfo, type PeerDetail } from '@/api';
import Badge from '@/ui/Badge.vue';
import Button from '@/ui/Button.vue';
import CopyText from '@/ui/CopyText.vue';
import KeyValue, { type KeyValueRow } from '@/ui/KeyValue.vue';
import RowMenu from '@/ui/RowMenu.vue';
import StatusDot from '@/ui/StatusDot.vue';
import { usePageTitle } from '@/ui/nav';
import DeviceActivity from '@/components/DeviceActivity.vue';
import { getAdmissionWebhook, getPeer } from '@/utilities/api';
import { useDeviceActions } from '@/utilities/deviceActions';
import { ago, isOnline, shortTime } from '@/utilities/devices';

const props = defineProps<{ id: string }>();
const router = useRouter();
const title = usePageTitle();
const device = ref<PeerDetail | null>(null);
const notFound = ref(false);
const error = ref('');
const activity = ref<InstanceType<typeof DeviceActivity> | null>(null);
const webhook = ref<AdmissionWebhookInfo>({ device_admission: false, enabled: false, url: '', public_key: '' });
const { admissionActions, moreActions } = useDeviceActions(webhook, () => { load(); activity.value?.load(); });

function goBack(): void {
    const prev = window.history.state?.back as string | null | undefined;
    if (prev && prev.startsWith('/ui/devices') && !prev.startsWith('/ui/devices/')) router.back();
    else router.push({ name: 'devices' });
}

function load(): void {
    getPeer(props.id)
        .then((d) => { device.value = d; error.value = ''; title.value = d.info.hostname || d.id; })
        .catch((e) => {
            if (e?.response?.status === 404) notFound.value = true;
            else error.value = `Device not loaded: ${e?.response?.status ?? e}`;
        });
}

const identity = computed<KeyValueRow[]>(() => {
    const d = device.value; if (!d) return [];
    return [
        { key: 'os', label: 'OS', value: d.info.os },
        { key: 'version', label: 'Version', value: d.info.version, mono: true },
        { key: 'cpu', label: 'CPU', value: d.info.cpu },
        { key: 'memory', label: 'Memory', value: d.info.memory },
        { key: 'ip', label: 'IP', value: d.info.ip, mono: true },
        { key: 'user', label: 'Desktop user', value: d.info.username },
        { key: 'first-seen', label: 'First seen', value: shortTime(d.created_at) },
        { key: 'last-online', label: 'Last online', value: isOnline(d.last_online) ? 'now' : ago(d.last_online), title: shortTime(d.last_online) },
    ];
});

const admission = computed<KeyValueRow[]>(() => {
    const d = device.value; if (!d) return [];
    return [
        { key: 'enabled', label: 'Enabled', value: d.status === 0 ? 'No (disabled)' : 'Yes' },
        { key: 'admission', label: 'State', value: webhook.value.device_admission ? d.admission : `${d.admission} (admission off)` },
        { key: 'decided', label: 'Decided', value: d.admission_at ? `${shortTime(d.admission_at)} by ${d.admission_by ?? '—'}` : null },
        { key: 'webhook', label: 'Webhook', value: d.admission_webhook_result ? `${shortTime(d.admission_webhook_at)} · ${d.admission_webhook_result}` : null },
    ];
});

const access = computed<KeyValueRow[]>(() => {
    const d = device.value; if (!d) return [];
    const policyState = d.policy.up_to_date === true ? 'up to date' : d.policy.up_to_date === false ? 'out of date' : 'unknown';
    return [
        { key: 'signed-in', label: 'Signed in', value: `${d.signed_in ?? 'nobody'} (same-user access: ${d.same_user_access ? 'on' : 'off'})` },
        { key: 'policy', label: 'Policy', value: `${d.policy.name} · ${policyState}` },
    ];
});

onMounted(() => {
    load();
    getAdmissionWebhook().then((info) => (webhook.value = info)).catch(() => undefined);
});
onUnmounted(() => { title.value = ''; });
</script>
