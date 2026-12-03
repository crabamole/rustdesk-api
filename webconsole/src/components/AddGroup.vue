<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
  <Dialog open title="Add group" @close="closeModal()">
    <div class="flex flex-col gap-3">
      <Field label="Group name" for="name">
        <Input v-model="name" id="name" name="name" type="text" required />
      </Field>
      <Field label="Note" for="note">
        <Input v-model="note" id="note" name="note" type="text" required />
      </Field>
    </div>
    <template #footer>
      <Button @click="closeModal()">Cancel</Button>
      <Button variant="primary" @click="addGroup()">Add</Button>
    </template>
  </Dialog>
</template>

<script setup lang="ts">
import Button from '@/ui/Button.vue';
import Dialog from '@/ui/Dialog.vue';
import Field from '@/ui/Field.vue';
import Input from '@/ui/Input.vue';
import { useToast } from '@/ui/toast';
import { ref } from 'vue';
import { useUserStore } from '@/stores/sctgDeskStore';
import { GroupApi, AddGoupRequest } from '@/api';
const toast = useToast();
const name = ref("");
const note = ref("");

const emit = defineEmits(['add_group_close', 'group_added'])

/**
 * Closes the modal by emitting the 'add_group_close' event.
 *
 * @return {void}
 */
function closeModal(): void {
  emit('add_group_close')
}

/**
 * Adds a new group using the GroupApi service.
 *
 * @return {void} Emits 'group_added' event upon successful addition of the group.
 */
function addGroup(): void {
  const groupApi = new GroupApi(useUserStore().api_configuration);
  const request: AddGoupRequest = {
    name: name.value,
    note: note.value,
    allowed_incomings: [],
    allowed_outgoings: [],
  }
  groupApi.groupAdd(request).then(() => {
    emit('group_added')
  }).catch(() => {
    toast.error("Failed to add group: a group with this name may already exist");
  })
}
</script>
