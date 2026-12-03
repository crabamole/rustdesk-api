<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <Dialog open title="Edit user" @close="closeModal()">
        <div class="flex flex-col gap-3">
            <Field label="Username" for="name">
                <Input v-model="name" id="name" name="name" type="text" required readonly />
            </Field>
            <Field label="Email" for="email">
                <Input v-model="email" id="email" name="email" type="text" required />
            </Field>
            <Field label="Note" for="note">
                <Input v-model="note" id="note" name="note" type="text" />
            </Field>
            <Switch v-model="is_admin" id="is_admin" label="Administrator" />
            <Field label="Group" for="grp">
                <SearchSelect v-model="grp" id="grp" :search="searchGroupNames" />
            </Field>
        </div>
        <template #footer>
            <Button @click="closeModal()">Cancel</Button>
            <Button variant="primary" @click="updateUser()">Save</Button>
        </template>
    </Dialog>
</template>
<script setup lang="ts">
import { onMounted } from 'vue';
import { ref } from 'vue';
import { UpdateUserRequest, UserApi, UserListResponse } from '@/api';
import { searchGroupNames } from '@/utilities/api';
import SearchSelect from './SearchSelect.vue';
import Button from '@/ui/Button.vue';
import Dialog from '@/ui/Dialog.vue';
import Field from '@/ui/Field.vue';
import Input from '@/ui/Input.vue';
import Switch from '@/ui/Switch.vue';
import { useToast } from '@/ui/toast';
import { useUserStore } from '@/stores/sctgDeskStore';

const userStore = useUserStore();
const toast = useToast();
const name = ref("");
const email = ref("");
const note = ref("");
const is_admin = ref(false);
const grp = ref("");

/**
 * Props
 * @prop {string} username: username to edit
 * @prop {string} uuid: uuid of the user to edit
 *
 * Emits
 * @event update_user_close: asks parent to close the modal
 * @event user_updated: emits when user is updated
 */
const emit = defineEmits(['update_user_close', 'user_updated'])
const props = withDefaults(defineProps<{
    username: string;
    uuid: string;
}>(),
    {
        username: '',
        uuid: ''
    })

onMounted(() => {
    getUser(props.username).then((data) => {
        if (data.length > 0) {
            name.value = data[0].name;
            email.value = data[0].email;
            is_admin.value = data[0].is_admin;
            note.value = data[0].note;
            grp.value = data[0].group_name;
        }
    });
});

/**
 * Updates a user with the provided information.
 *
 * @return {void} This function does not return anything.
 */
function updateUser(): void {
    // Add user
    const user_request: UpdateUserRequest = {
        "uuid": props.uuid,
        "name": name.value,
        "email": email.value,
        "is_admin": is_admin.value,
        "note": note.value,
        "group_name": grp.value
    }
    const userApi = new UserApi(userStore.api_configuration);
    userApi.userUpdate(user_request).then((response) => {
        if (response.status == 200 && response.data.msg == "success" && response.data.total > 0) {
            closeModal();
        }
        else {
            toast.error("Failed to update user");
        }
    });
}

/**
 * Retrieves the list of users from the API.
 *
 * @return {Promise<UserListResponse[]>} A promise that resolves to the list of users.
 */
function getUser(username: string): Promise<UserListResponse[]> {
    const userApi = new UserApi(userStore.api_configuration);
    return new Promise<UserListResponse[]>((resolve, reject) => {
        userApi.users(1, 1, undefined, username).then((response) => {
            if (response.status == 200 && response.data.msg == "success") {
                resolve(response.data.data);
            }
            else {
                resolve([] as UserListResponse[]);
            }
        }).catch((error) => {
            console.error(error);
            resolve([] as UserListResponse[]);
        });
    });
}
function closeModal() {
    emit('update_user_close')
}
</script>