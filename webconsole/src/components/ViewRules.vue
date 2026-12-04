<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <Dialog open title="Rules" @close="emit('viewRulesCancel')">
        <DataTable :columns="columns" :rows="rules" :row-key="(r: AbRule) => r.guid" empty="No rules">
            <template #cell-guid="{ row }"><CopyText :value="row.guid" class="whitespace-nowrap text-muted" /></template>
            <template #cell-rights="{ row }"><span class="whitespace-nowrap">{{ decodeRights(row.rule) }}</span></template>
            <template #cell-actions="{ row }">
                <Button variant="ghost" size="sm" @click="deleteRule(row.guid)">Delete</Button>
            </template>
        </DataTable>
        <template #footer>
            <Button variant="primary" @click="emit('viewRulesOK')">OK</Button>
        </template>
    </Dialog>
</template>
<script setup lang="ts">
import { AbRule, AddressBookApi, AbRuleDeleteRequest } from '@/api';
import { useUserStore } from '@/stores/sctgDeskStore';
import { computed, onMounted, ref } from 'vue';
import Button from '@/ui/Button.vue';
import CopyText from '@/ui/CopyText.vue';
import DataTable from '@/ui/DataTable.vue';
import Dialog from '@/ui/Dialog.vue';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
const emit = defineEmits(['viewRulesOK', 'viewRulesCancel'])
const userStore = useUserStore();
const configuration = userStore.api_configuration;

const props = defineProps<{
    ab: string,
}>()

const rules = ref<AbRule[]>([]);

const h = createColumnHelper<typeof tableFeatures, AbRule>();
const columns = computed<Col<AbRule>[]>(() => [
    h.display({ id: 'guid', header: 'GUID' }),
    h.accessor('group', { header: 'Group' }),
    h.accessor('user', { header: 'User' }),
    h.display({ id: 'rights', header: 'Rights' }),
    h.display({ id: 'actions', header: '' }),
]);

function getRules(ab: string) {
    return new Promise<AbRule[]>((resolve, reject) => {
        const addressBookApi = new AddressBookApi(configuration);
        addressBookApi.abRules(1, 4294967295, ab).then((response) => {
            resolve(response.data.data);
        }).catch((error) => {
            console.error(error);
            reject();
        });
    });
}

function refreshRules() {
    getRules(props.ab).then((data) => {
        rules.value = data;
    });
}
onMounted(() => {
   refreshRules();
});

function decodeRights(rights: number): string {
    switch (rights) {
        case 0:
            return "None";
        case 1:
            return "Read-only";
        case 2:
            return "Read/Write";
        case 3:
            return "Full Control";
        default:
            return "Unknown";
    }
}

function deleteRule(rule: string): void {
    const deleteRuleRequest = {
        guid: rule,
    } as AbRuleDeleteRequest;

    const addressBookApi = new AddressBookApi(configuration);
    addressBookApi.abRuleDelete(deleteRuleRequest).then(() => {
        refreshRules();
    }).catch((error) => {
        console.error(error);
    });
}
</script>
