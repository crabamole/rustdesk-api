<template>
    <SettingsSection title="Audit retention" testid="retention"
        description="Days every audit log is kept. 0 keeps every row; otherwise 7 to 3650. Older rows are deleted once an hour.">
        <Field label="Days" :help="`Default ${defaultDays}`" :error="daysError" for="retention-days">
            <Input id="retention-days" v-model.number="days" type="number" min="0" max="3650" data-testid="retention-days" class="w-28" @input="daysError = ''" />
        </Field>
        <p v-if="loadError" class="text-xs text-danger" data-testid="retention-error">Cannot load the retention policy: {{ loadError }}</p>
        <p class="text-xs text-muted" data-testid="retention-last">{{ lastText }}</p>
        <template #footer>
            <Button variant="primary" @click="save" :disabled="!loaded" data-testid="retention-save">Save</Button>
        </template>
    </SettingsSection>
</template>
<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { getAuditRetention, setAuditRetention } from '@/utilities/api';
import type { AuditPurgeRun, AuditRetentionResponse } from '@/api';
import Button from '@/ui/Button.vue';
import Field from '@/ui/Field.vue';
import Input from '@/ui/Input.vue';
import SettingsSection from '@/ui/SettingsSection.vue';
import { useToast } from '@/ui/toast';

const toast = useToast();
const days = ref(0);
const defaultDays = ref(0);
const daysError = ref('');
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
        daysError.value = 'Retention not saved: enter a whole number of days.';
        return;
    }
    daysError.value = '';
    setAuditRetention({ days: days.value })
        .then((r) => { show(r); toast.ok('Retention saved.'); })
        .catch((error) => toast.error(`Retention not saved: ${error?.response?.data ?? error?.response?.status ?? error}`));
}

onMounted(() => getAuditRetention().then(show).catch((error) => { loadError.value = String(error?.response?.data ?? error?.response?.status ?? error); }));
</script>
