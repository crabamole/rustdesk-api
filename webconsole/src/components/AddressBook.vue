<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <section :class="['rounded border border-line bg-panel p-4', props.class]">
        <div class="flex items-center justify-between gap-2">
            <h2 class="text-sm font-semibold">{{ name }}</h2>
            <RowMenu v-if="!props.isPersonal" label="Actions" :items="actions" />
        </div>
        <DataTable class="mt-3" :columns="columns" :rows="peers" :row-key="(p: AbPeer) => p.id" empty="No entries">
            <template #cell-id="{ row }"><CopyText :value="row.id" class="whitespace-nowrap" /></template>
        </DataTable>
    </section>
    <ViewRules v-if="isViewRulesVisible" :ab="props.ab" @viewRulesOK="isViewRulesVisible = false"
        @viewRulesCancel="isViewRulesVisible = false" />
    <AddRule v-if="isAddRulesVisible" :ab="props.ab" @addRuleOK="isAddRulesVisible = false"
        @add-rule-cancel="isAddRulesVisible = false"></AddRule>
    <EditAddressBook v-if="isEditNameVisible" :uuid="props.ab" @update_ab_edit_close="isEditNameVisible = false" @ab_updated="abUpdated()"/>
</template>
<script setup lang="ts">
import { AbPeer } from '@/api';
import { computed, ref } from 'vue';
import ViewRules from '@/components/ViewRules.vue';
import AddRule from '@/components/AddRule.vue';
import EditAddressBook from '@/components/EditAddressBook.vue';
import { useUserStore } from '@/stores/sctgDeskStore';
import { AddressBookApi } from '@/api';
import CopyText from '@/ui/CopyText.vue';
import DataTable from '@/ui/DataTable.vue';
import RowMenu, { type RowAction } from '@/ui/RowMenu.vue';
import { useConfirm } from '@/ui/confirm';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { useToast } from '@/ui/toast';

const isViewRulesVisible = ref(false);
const isAddRulesVisible = ref(false);
const isEditNameVisible = ref(false);
const emit = defineEmits(['needRefresh'])
const toast = useToast();
const confirm = useConfirm();


const props = withDefaults(defineProps<{
    name: string,
    ab: string,
    peers: AbPeer[],
    isPersonal?: boolean,
    class?: string,
}>(), {
    isPersonal: false,
    class: "",
})

const h = createColumnHelper<typeof tableFeatures, AbPeer>();
const columns = computed<Col<AbPeer>[]>(() => [
    h.display({ id: 'id', header: 'Id' }),
    h.accessor('alias', { header: 'Alias' }),
    h.accessor('hostname', { header: 'Hostname' }),
    h.accessor('login_name', { header: 'Login' }),
    h.accessor('platform', { header: 'Platform' }),
    h.accessor('username', { header: 'Username' }),
]);

const actions: RowAction[] = [
    { label: 'View rules', onSelect: () => { isViewRulesVisible.value = true; } },
    { label: 'Add rule', onSelect: () => { isAddRulesVisible.value = true; } },
    { label: 'Edit address book', onSelect: () => { isEditNameVisible.value = true; } },
    { label: 'Delete address book', danger: true, onSelect: () => deleteAddressBook() },
];

/**
 * Deletes the address book after confirming with the user. 
 *
 * @return {void} 
 */
async function deleteAddressBook(): Promise<void> {
    if (!(await confirm({ title: 'Delete address book', body: 'Are you sure you want to delete this address book ?', ok: 'Delete', danger: true }))) return;
    const addressBookApi = new AddressBookApi(useUserStore().api_configuration);
    addressBookApi.abSharedDelete([props.ab]).then(() => {
        toast.ok('Address book deleted.');
        emit('needRefresh');
    }).catch((error) => {
        console.error("Error deleting address book", error)
        toast.error('Failed to delete address book');
    })
}

/**
 * Updates the state to hide the edit name display and emits the 'needRefresh' event.
 *
 */
function abUpdated() {
    isEditNameVisible.value = false;
    emit('needRefresh');
}
</script>
