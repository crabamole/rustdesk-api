<template>
  <div class="flex flex-col gap-3">
    <div class="flex items-center justify-between gap-2">
      <p class="text-xs text-muted">What needs action now. Each item opens the page where you act.</p>
      <Button @click="load" :disabled="loading" data-testid="overview-refresh">Refresh</Button>
    </div>
    <p v-if="error" class="text-xs text-danger" data-testid="overview-error">Cannot load the overview: {{ error }}</p>
    <template v-if="data">
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <RouterLink v-for="t in tiles" :key="t.testid" :to="t.to" :data-testid="t.testid"
          class="flex flex-col gap-1 rounded border border-line bg-panel p-4 hover:border-accent">
          <span class="flex items-center gap-2 text-xs text-muted"><StatusDot :tone="t.action ? 'warn' : 'idle'" />{{ t.label }}</span>
          <span class="text-lg font-semibold">{{ t.value }}</span>
        </RouterLink>
      </div>
      <SettingsSection title="Server settings" description="Set in the chart; read-only here." testid="overview-settings">
        <dl class="grid grid-cols-[auto_auto_1fr] items-center gap-x-4 gap-y-1 text-[13px]">
          <template v-for="s in settings" :key="s.key">
            <dt>{{ s.label }}</dt>
            <dd :data-testid="`overview-setting-${s.key}`"><Badge :tone="s.on ? 'ok' : 'idle'">{{ s.on ? 'On' : 'Off' }}</Badge></dd>
            <dd class="text-xs text-muted"><code>{{ s.env }}</code></dd>
          </template>
        </dl>
      </SettingsSection>
    </template>
  </div>
</template>
<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { RouterLink } from 'vue-router';
import type { Overview } from '@/api';
import { getOverview } from '@/utilities/api';
import Badge from '@/ui/Badge.vue';
import Button from '@/ui/Button.vue';
import SettingsSection from '@/ui/SettingsSection.vue';
import StatusDot from '@/ui/StatusDot.vue';

const data = ref<Overview | null>(null);
const error = ref('');
const loading = ref(false);
// Connections still open at this time: the Connections tab's `from` keeps rows with no end or ending later.
const loadedAt = ref(0);

const EXPORT_STATE: Record<string, string> = { not_configured: 'Not configured', sending: 'Sending', stopped: 'Stopped', failing: 'Failing' };

const tiles = computed(() => {
  const d = data.value;
  if (!d) return [];
  const e = d.export_status;
  const lag = (e.state === 'sending' || e.state === 'failing') && e.lag_secs != null ? `, lag ${e.lag_secs} s` : '';
  return [
    { testid: 'overview-devices', label: 'Devices', value: `${d.devices.online} / ${d.devices.total} online`, to: '/ui/devices?online=true', action: false, show: true },
    { testid: 'overview-pending', label: 'Pending admission', value: `${d.devices.pending} pending`, to: '/ui/devices?admission=0', action: d.devices.pending > 0, show: d.settings.device_admission },
    { testid: 'overview-connections', label: 'Active connections', value: `${d.connections_active} active`, to: `/ui/audit?kind=conn&from=${loadedAt.value}`, action: false, show: true },
    { testid: 'overview-alarms', label: 'Alarms', value: `${d.alarms_24h} in 24 h`, to: '/ui/audit?kind=alarm', action: d.alarms_24h > 0, show: true },
    { testid: 'overview-export', label: 'Audit export', value: `${EXPORT_STATE[e.state] ?? e.state}${lag}`, to: '/ui/audit-settings', action: e.state === 'failing' || e.state === 'stopped', show: true },
  ].filter((t) => t.show);
});

const settings = computed(() => {
  const s = data.value?.settings;
  if (!s) return [];
  return [
    { key: 'device_admission', label: 'Device admission', env: 'DEVICE_ADMISSION', on: s.device_admission },
    { key: 'admission_webhook', label: 'Admission webhook', env: 'ADMISSION_WEBHOOK_URL', on: s.admission_webhook },
    { key: 'same_user_access', label: 'Same-user access', env: 'SAME_USER_ACCESS', on: s.same_user_access },
    { key: 'oauth2_create_user', label: 'New OIDC users active', env: 'OAUTH2_CREATE_USER', on: s.oauth2_create_user },
    { key: 'audit_export', label: 'Audit export', env: 'AUDIT_EXPORT_ENDPOINT', on: s.audit_export },
  ];
});

function load(): void {
  loading.value = true;
  getOverview()
    .then((r) => { data.value = r; loadedAt.value = Math.floor(Date.now() / 1000); error.value = ''; })
    .catch((e) => { error.value = String(e?.response?.data ?? e?.response?.status ?? e); })
    .finally(() => { loading.value = false; });
}

onMounted(load);
</script>
