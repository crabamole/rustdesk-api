<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <div class="flex flex-col gap-3">
        <Toolbar>
            <Input v-model="list.q.value" type="search" placeholder="Search name" class="w-full max-w-sm" />
            <template #actions>
                <Button variant="primary" @click="toggle_add_group">Add group</Button>
            </template>
        </Toolbar>
        <DataTable :columns="columns" :rows="list.items.value" :row-key="(g: Group) => g.guid" :loading="loading"
            :error="error" empty="No groups" testid="groups-table">
            <template #cell-guid="{ row }"><CopyText :value="row.guid" class="whitespace-nowrap text-muted" /></template>
            <template #cell-actions="{ row }">
                <RowMenu :items="actions(row)" />
            </template>
        </DataTable>
        <Pager :current="list.current.value" :total="list.total.value" :page-size="list.pageSize" @go="list.load" />
    </div>
    <AddGroup v-if="bModalAddGroup" @add_group_close="toggle_add_group"
        @group_added="refresh_groups(); bModalAddGroup = false" />
    <EditGroup v-if="bModalEditGroup" @edit_group_close="toggle_edit_group"
        @group_updated="refresh_groups(); bModalEditGroup = false" :uuid="uuid" />
</template>
<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import { Group, GroupApi } from '@/api';
import { listGroups } from '@/utilities/api';
import { usePagedList } from '@/utilities/paged';
import AddGroup from './AddGroup.vue';
import EditGroup from './EditGroup.vue';
import Button from '@/ui/Button.vue';
import CopyText from '@/ui/CopyText.vue';
import DataTable from '@/ui/DataTable.vue';
import Input from '@/ui/Input.vue';
import Pager from '@/ui/Pager.vue';
import RowMenu, { type RowAction } from '@/ui/RowMenu.vue';
import Toolbar from '@/ui/Toolbar.vue';
import { useConfirm } from '@/ui/confirm';
import { usePageSummary } from '@/ui/nav';
import { createColumnHelper, tableFeatures, type Col } from '@/ui/table';
import { useToast } from '@/ui/toast';
import { useUserStore } from '@/stores/sctgDeskStore';
const bModalAddGroup = ref(false);
const bModalEditGroup = ref(false);
const uuid = ref("");
const toast = useToast();
const confirm = useConfirm();
const summary = usePageSummary();
const list = usePagedList(listGroups);
const loading = ref(true);
const error = ref('');

const h = createColumnHelper<typeof tableFeatures, Group>();
const columns = computed<Col<Group>[]>(() => [
    h.display({ id: 'guid', header: 'Guid' }),
    h.accessor('name', { header: 'Name' }),
    h.accessor('note', { header: 'Note' }),
    h.display({ id: 'actions', header: '' }),
]);

watch([list.items, list.total], () => {
    summary.value = `${list.total.value}`;
});

onMounted(() => {
    refresh_groups(1);
});

function actions(group: Group): RowAction[] {
    return [
        { label: 'Edit', onSelect: () => toggle_edit_group(group.guid) },
        { label: 'Delete', danger: true, onSelect: () => delete_group(group.guid) },
    ];
}

/**
 * Refreshes the groups by fetching the latest data from the API and updating the `groups` value.
 *
 * @return {void}
 */
function refresh_groups(n?: number): void {
    list.load(n).then(() => { error.value = ''; }).catch((e) => { error.value = `Groups not loaded: ${e?.response?.status ?? e}`; }).finally(() => { loading.value = false; });
}

/**
 * Deletes a group using the GroupApi service.
 *
 * @param {string} groupGuid The GUID of the group to delete.
 * @return {void} This function does not return anything.
 */
async function delete_group(groupGuid: string): Promise<void> {
    if (!(await confirm({ title: 'Delete group', body: 'Are you sure you want to delete this group?', ok: 'Delete', danger: true }))) return;
    const groupApi = new GroupApi(useUserStore().api_configuration);
    groupApi.groupDelete([], groupGuid).then(() => {
        toast.ok('Group deleted.');
        refresh_groups();
    });
}
/**
 * Toggles the value of `bModalAddGroup` to show or hide the AddGroup component.
 *
 * @return {void} This function does not return anything.
 */
function toggle_add_group(): void {
    bModalAddGroup.value = !bModalAddGroup.value;
}

/**
 * Toggles the value of `bModalEditGroup` to show or hide the EditGroup component.
 *
 * @return {void} This function does not return anything.
 */
function toggle_edit_group(groupGuid: string): void {
    uuid.value = groupGuid;
    bModalEditGroup.value = !bModalEditGroup.value;
}
</script>
