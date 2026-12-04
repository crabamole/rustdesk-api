<template>
    <div class="flex flex-col gap-3">
        <p class="max-w-[80ch] text-xs text-muted">
            Settings pushed to every device. They limit what a device allows when someone connects to it,
            not what its user can do on other machines. Devices pick up a change within about 15 seconds;
            a user can change a setting locally afterwards until the policy is saved or re-pushed again.
        </p>
        <p class="text-xs text-muted" data-testid="policy-precedence">Settings fixed by the device build take precedence over the policy.</p>
        <DataTable :columns="columns" :rows="keys" :row-key="(k: PolicyKeyInfo) => k.key" empty="No settings">
            <template #cell-setting="{ row }">
                {{ row.label }} <span class="ml-1 font-mono text-muted">{{ row.key }}</span>
            </template>
            <template #cell-value="{ row }">
                <Select v-model="choices[row.key]" :data-key="row.key">
                    <option :value="NOT_MANAGED">Not managed</option>
                    <option v-for="v in row.values" :key="v" :value="v">{{ valueLabel(v, row.key) }}</option>
                </Select>
            </template>
        </DataTable>
        <p class="text-xs text-muted">Not managed leaves devices as they are.</p>
        <div class="flex flex-wrap items-center gap-2">
            <Button variant="primary" @click="save" :disabled="keys.length === 0">Save</Button>
            <Button v-if="!confirming" @click="confirming = true" :disabled="keys.length === 0">Re-push to all devices</Button>
            <span v-else class="flex flex-wrap items-center gap-2">
                <span class="text-xs">Devices lose local changes to managed settings.</span>
                <Button variant="danger" @click="repush">Re-push</Button>
                <Button variant="ghost" @click="confirming = false">Cancel</Button>
            </span>
            <span class="text-xs text-muted">Last changed: {{ lastChanged }}</span>
            <span class="text-xs" role="status">{{ message }}</span>
        </div>
    </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { PolicyKeyInfo, Strategy, StrategyApi } from '@/api';
import { useUserStore } from '@/stores/sctgDeskStore';
import { NOT_MANAGED, choicesFromOptions, optionsFromChoices, valueLabel } from '@/utilities/policy';
import Button from '@/ui/Button.vue';
import DataTable from '@/ui/DataTable.vue';
import Select from '@/ui/Select.vue';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';

const DEFAULT_STRATEGY = '018f2556-2316-7a02-b31c-5599e7cd5b5e';
const keys = ref([] as PolicyKeyInfo[]);
const choices = ref({} as Record<string, string>);
const modifiedAt = ref(0);
const confirming = ref(false);
const message = ref('');
const h = createColumnHelper<typeof tableFeatures, PolicyKeyInfo>();
const columns: Col<PolicyKeyInfo>[] = [
    h.display({ id: 'setting', header: 'Setting' }),
    h.display({ id: 'value', header: 'Value' }),
];
const lastChanged = computed(() => (modifiedAt.value ? new Date(modifiedAt.value).toLocaleString() : '-'));

function api(): StrategyApi {
    return new StrategyApi(useUserStore().api_configuration);
}

function show(strategy: Strategy): void {
    keys.value = strategy.keys;
    choices.value = choicesFromOptions(strategy.keys.map((k) => k.key), strategy.options);
    modifiedAt.value = strategy.modified_at;
}

function fail(error: any): void {
    console.error(error);
    message.value = `Failed: ${error?.response?.data ?? error}`;
}

onMounted(() => {
    api().strategyGet(DEFAULT_STRATEGY).then((r) => show(r.data)).catch(fail);
});

function save(): void {
    api().strategyUpdate({ options: optionsFromChoices(choices.value) }, DEFAULT_STRATEGY)
        .then((r) => { show(r.data); message.value = 'Saved'; })
        .catch(fail);
}

function repush(): void {
    confirming.value = false;
    api().strategyRepush(DEFAULT_STRATEGY)
        .then((r) => { show(r.data); message.value = 'Re-pushed'; })
        .catch(fail);
}
</script>
