<template>
    <section class="bg-white dark:bg-dark mb-6" data-testid="retention">
        <div class="container mx-auto px-4">
            <h2 class="mb-2 text-lg font-semibold">Audit retention</h2>
            <p class="mb-3 text-sm text-gray-600">Days every audit log is kept. 0 keeps every row; otherwise 7 to 3650. Older rows are deleted once an hour.</p>
            <label class="text-sm">
                <span class="block">Days</span>
                <input v-model.number="days" type="number" min="0" max="3650" data-testid="retention-days"
                    class="w-28 rounded-md border-gray-300" />
                <span class="block text-xs text-slate-500">Default {{ defaultDays }}</span>
            </label>
            <button @click="save" :disabled="!loaded" data-testid="retention-save" class="mt-3 block rounded-md bg-slate-600 px-4 py-2 text-white disabled:opacity-50">Save</button>
            <p v-if="loadError" class="mt-2 text-sm text-red-600" data-testid="retention-error">Cannot load the retention policy: {{ loadError }}</p>
            <p class="mt-2 text-xs text-slate-500" data-testid="retention-last">{{ lastText }}</p>
        </div>
    </section>
</template>
<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { getAuditRetention, setAuditRetention } from '@/utilities/api';
import type { AuditPurgeRun, AuditRetentionResponse } from '@/api';

const days = ref(0);
const defaultDays = ref(0);
const last = ref<AuditPurgeRun | null>(null);
const loaded = ref(false);
const loadError = ref('');

const lastText = computed(() => {
    if (!last.value) return 'No purge yet.';
    const rows = Object.entries(last.value.deleted).map(([k, n]) => `${k} ${n}`).join(', ');
    return `Last purge ${new Date(last.value.at * 1000).toLocaleString()}: ${rows}`;
});

function show(r: AuditRetentionResponse): void {
    days.value = r.days;
    defaultDays.value = r.default;
    last.value = r.last_purge ?? null;
    loaded.value = true;
}

function save(): void {
    if (!Number.isInteger(days.value)) {
        window.alert('Retention not saved: enter a whole number of days.');
        return;
    }
    setAuditRetention({ days: days.value })
        .then((r) => { show(r); window.alert('Retention saved.'); })
        .catch((error) => window.alert(`Retention not saved: ${error?.response?.data ?? error?.response?.status ?? error}`));
}

onMounted(() => getAuditRetention().then(show).catch((error) => { loadError.value = String(error?.response?.data ?? error?.response?.status ?? error); }));
</script>
