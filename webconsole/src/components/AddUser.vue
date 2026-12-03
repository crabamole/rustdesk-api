<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <Dialog open title="Add user" @close="closeModal()">
        <div class="flex flex-col gap-3">
            <Field label="Username" for="name">
                <Input v-model="name" id="name" name="name" type="text" required />
            </Field>
            <Field label="Email" for="email">
                <Input v-model="email" id="email" name="email" type="text" required />
            </Field>
            <Switch v-model="is_admin" id="is_admin" label="Administrator" />
            <Field label="Group" for="grp">
                <SearchSelect v-model="grp" id="grp" :search="searchGroupNames" />
            </Field>
        </div>
        <template #footer>
            <Button @click="closeModal()">Cancel</Button>
            <Button variant="primary" @click="addUser()">Add</Button>
        </template>
    </Dialog>
</template>
<script setup lang="ts">
import Button from '@/ui/Button.vue';
import Dialog from '@/ui/Dialog.vue';
import Field from '@/ui/Field.vue';
import Input from '@/ui/Input.vue';
import Switch from '@/ui/Switch.vue';
import { useToast } from '@/ui/toast';
import { onMounted } from 'vue';
import { ref } from 'vue';
import { AddUserRequest, UserApi } from '@/api';
import { searchGroupNames } from '@/utilities/api';
import SearchSelect from './SearchSelect.vue';
import { useUserStore } from '@/stores/sctgDeskStore';

const userStore = useUserStore();
const toast = useToast();
const name = ref("");
const email = ref("");
const is_admin = ref(false);
const grp = ref("");

const emit = defineEmits(['add_user_close', 'user_added'])

onMounted(() => {
    searchGroupNames("").then((found) => {
        if (grp.value === "" && found.length > 0) grp.value = found[0].value;
    });
});

/**
 * Adds a new user to the system.
 *
 * @return {void} This function does not return anything. It shows an error if the user does not fill in all fields,
 * If the user is successfully added, it closes the dialog. Otherwise, it shows an error indicating that the user failed to be added.
 */
function addUser(): void {
    if (name.value == "" || email.value == "") {
        toast.error("Fill in every field.");
        return;
    }
    // Add user
    const user_request: AddUserRequest = {
        "name": name.value,
        "email": email.value,
        "is_admin": is_admin.value,
        "group_name": grp.value
    }
    const userApi = new UserApi(userStore.api_configuration);
    userApi.userAdd(user_request).then((response) => {
        if (response.status == 200 && response.data.msg == "success") {
            closeModal();
        }
        else {
            toast.error("Failed to add user");
        }
    });
}

/**
 * Closes the modal by emitting the 'add_user_close' event.
 *
 * @return {void} This function does not return anything.
 */
function closeModal(): void {
    emit('add_user_close')
}
</script>