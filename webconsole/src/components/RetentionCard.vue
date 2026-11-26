<template>
    <section class="bg-white dark:bg-dark mb-6" data-testid="retention">
        <div class="container mx-auto px-4">
            <h2 class="mb-2 text-lg font-semibold">Retention</h2>
            <p class="mb-3 text-sm text-gray-600">Days each log is kept. 0 keeps every row; otherwise 7 to 3650. Older rows are deleted once an hour.</p>
            <div class="flex flex-wrap gap-4">
                <label v-for="k in KINDS" :key="k.key" class="text-sm">
                    <span class="block">{{ k.label }}</span>
                    <input v-model.number="limits[k.key]" type="number" min="0" max="3650" :data-testid="`retention-${k.key}`"
                        class="w-28 rounded-md border-gray-300" />
                    <span class="block text-xs text-slate-500">Default {{ defaults[k.key] }}</span>
                </label>
            </div>
            <button @click="save" :disabled="!loaded" data-testid="retention-save" class="mt-3 rounded-md bg-slate-600 px-4 py-2 text-white disabled:opacity-50">Save</button>
            <p v-if="loadError" class="mt-2 text-sm text-red-600" data-testid="retention-error">Cannot load the retention policy: {{ loadError }}</p>
            <p class="mt-2 text-xs text-slate-500" data-testid="retention-last">{{ lastText }}</p>
        </div>
    </section>
</template>
<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { getAuditRetention, setAuditRetention } from '@/utilities/api';
import type { AuditPurgeRun, AuditRetention, AuditRetentionResponse } from '@/api';

const KINDS: { key: keyof AuditRetention; label: string }[] = [
    { key: 'conn', label: 'Connections' }, { key: 'file', label: 'File transfers' }, { key: 'clipboard', label: 'Clipboard' },
    { key: 'login', label: 'Logins' }, { key: 'alarm', label: 'Alarms' }, { key: 'console', label: 'Console actions' },
];
const limits = ref<AuditRetention>({ conn: 0, file: 0, login: 0, alarm: 0, clipboard: 0, console: 0 });
const defaults = ref<AuditRetention>({ ...limits.value });
const last = ref<AuditPurgeRun | null>(null);
const loaded = ref(false);
const loadError = ref('');

const lastText = computed(() => {
    if (!last.value) return 'No purge yet.';
    const rows = Object.entries(last.value.deleted).map(([k, n]) => `${k} ${n}`).join(', ');
    return `Last purge ${new Date(last.value.at * 1000).toLocaleString()}: ${rows}`;
});

function show(r: AuditRetentionResponse): void {
    limits.value = { ...r.limits };
    defaults.value = r.defaults;
    last.value = r.last_purge ?? null;
    loaded.value = true;
}

function save(): void {
    if (!KINDS.every((k) => Number.isInteger(limits.value[k.key]))) {
        window.alert('Retention not saved: every field needs a whole number of days.');
        return;
    }
    setAuditRetention(limits.value)
        .then((r) => { show(r); window.alert('Retention saved.'); })
        .catch((error) => window.alert(`Retention not saved: ${error?.response?.data ?? error?.response?.status ?? error}`));
}

onMounted(() => getAuditRetention().then(show).catch((error) => { loadError.value = String(error?.response?.data ?? error?.response?.status ?? error); }));
</script>
