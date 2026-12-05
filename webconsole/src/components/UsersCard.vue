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
            <Input v-model="list.q.value" type="search" placeholder="Search name or email" class="w-full max-w-sm" />
            <template #actions>
                <Button variant="primary" @click="toggle_add_user">Add user</Button>
            </template>
        </Toolbar>
        <DataTable :columns="columns" :rows="list.items.value" :row-key="(u: UserListResponse) => u.guid" :loading="loading"
            :error="error" empty="No users" testid="users-table">
            <template #cell-name="{ row }">
                <RouterLink :to="{ name: 'audit', query: { kind: 'conn', user: row.name } }" class="text-accent hover:underline"
                    data-testid="user-audit-link">{{ row.name }}</RouterLink>
            </template>
            <template #cell-status="{ row }">
                <Badge :tone="row.status == 1 ? 'ok' : 'idle'">{{ row.status == 1 ? 'Active' : 'Inactive' }}</Badge>
            </template>
            <template #cell-admin="{ row }">
                <Badge v-if="row.is_admin" tone="accent">Admin</Badge>
            </template>
            <template #cell-guid="{ row }"><CopyText :value="row.guid" class="whitespace-nowrap text-muted" /></template>
            <template #cell-actions="{ row }">
                <RowMenu v-if="userStore.user.admin" :items="actions(row)" />
            </template>
        </DataTable>
        <Pager :current="list.current.value" :total="list.total.value" :page-size="list.pageSize" @go="list.load" />
    </div>
    <AddUser @add_user_close="toggle_add_user" @user_added="refresh_users" v-if="bModalAddUser" />
    <EditUser v-if="bModalEditUser" @update_user_close="toggle_edit_user" :username="editUserName"
        :uuid="editUserUuid" />
</template>
<script setup lang="ts">
import { UserApi, EnableUserRequest, DeleteUserRequest, UserListResponse } from '@/api';
import { useUserStore } from '@/stores/sctgDeskStore';
import { computed, onBeforeMount, ref, watch } from 'vue';
import AddUser from '@/components/AddUser.vue';
import EditUser from '@/components/EditUser.vue';
import Badge from '@/ui/Badge.vue';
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
import { listUsers } from '@/utilities/api';
import { usePagedList } from '@/utilities/paged';
const userStore = useUserStore();
const toast = useToast();
const confirm = useConfirm();
const summary = usePageSummary();
const list = usePagedList(listUsers);
const loading = ref(true);
const error = ref('');
const bModalAddUser = ref(false);
const bModalEditUser = ref(false);
const editUserName = ref("");
const editUserUuid = ref("");

const h = createColumnHelper<typeof tableFeatures, UserListResponse>();
const columns = computed<Col<UserListResponse>[]>(() => [
    h.accessor('name', { header: 'Name' }),
    h.accessor('email', { header: 'Email' }),
    h.display({ id: 'status', header: 'Status' }),
    h.display({ id: 'admin', header: 'Admin' }),
    h.accessor('note', { header: 'Note' }),
    h.display({ id: 'guid', header: 'GUID' }),
    h.display({ id: 'actions', header: '' }),
]);

watch([list.items, list.total], () => {
    summary.value = `${list.total.value}`;
});

onBeforeMount(() => {
    refresh_users(1);
});

function actions(user: UserListResponse): RowAction[] {
    return [
        { label: 'Edit', onSelect: () => toggle_edit_user(user.name, user.guid) },
        { label: user.status == 1 ? 'Deactivate' : 'Activate', onSelect: () => toggle_user(user.name, user.guid, user.status == 1 ? false : true) },
        { label: 'Delete', danger: true, onSelect: () => delete_user(user.guid) },
    ];
}

/**
 * Toggles the value of `bModalAddUser` between `true` and `false`.
 *
 * @return {void} This function does not return anything.
 */
function toggle_add_user(): void {
    bModalAddUser.value = !bModalAddUser.value;
    refresh_users();
}

/**
 * Toggles the value of `bModalEditUser` between `true` and `false`.
 *
 * @return {void} This function does not return anything.
 */
function toggle_edit_user(username?: string, uuid?: string): void {
    editUserName.value = username || "";
    editUserUuid.value = uuid || "";
    bModalEditUser.value = !bModalEditUser.value;
    refresh_users();
}

/**
 * A function that toggles the user activation status.
 *
 * @param {string} username - The username of the user to toggle
 * @param {string} uuid - The unique identifier of the user
 * @param {boolean} activate - A boolean flag indicating whether to activate or deactivate the user
 * @return {void} This function does not return anything
 */
function toggle_user(username: string, uuid: string, activate: boolean): void {
    const userApi = new UserApi(userStore.api_configuration);
    const enableUserRequest = { rows: [uuid], disable: !activate } as EnableUserRequest;
    userApi.userEnable(enableUserRequest).then((response) => {
        if (response.status == 200 && response.data.msg == "success") {
            refresh_users();
        }
        else {
            toast.error(`Failed to ${activate ? 'activate' : 'deactivate'} user ${username}`);
        }
    });
}

/**
 * Refreshes the user data by fetching it asynchronously and updating the users value.
 *
 * @return {void} This function does not return anything directly but updates the users value asynchronously.
 */
function refresh_users(n?: number): void {
    list.load(n).then(() => { error.value = ''; }).catch((e) => { error.value = `Users not loaded: ${e?.response?.status ?? e}`; }).finally(() => { loading.value = false; });
}

/**
 * Deletes a user using the UserApi service.
 *
 * @param {string} uuid The GUID of the user to delete.
 * @return {void} This function does not return anything.
 */
async function delete_user(uuid: string): Promise<void> {
    if (!(await confirm({ title: 'Delete user', body: 'Delete this user? This cannot be undone.', ok: 'Delete', danger: true }))) return;
    const userApi = new UserApi(userStore.api_configuration);
    const delete_user_request: DeleteUserRequest = { rows: [uuid] };
    userApi.userDelete(delete_user_request).then((response) => {
        if (response.status == 200 && response.data.msg == "success") {
            toast.ok('User deleted.');
            refresh_users();
        }
        else {
            toast.error("Failed to delete user");
        }
    });
}
</script>
