<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
  <Dialog open title="Add shared address book" @close="closeModal()">
    <div class="flex flex-col gap-3">
      <Field label="Shared address book name" for="name">
        <Input v-model="name" id="name" name="name" type="text" required />
      </Field>
      <Field label="Note" for="note">
        <Input v-model="note" id="note" name="note" type="text" required />
      </Field>
    </div>
    <template #footer>
      <Button @click="closeModal()">Cancel</Button>
      <Button variant="primary" @click="addSharedAddressBook()">Add</Button>
    </template>
  </Dialog>
</template>

<script setup lang="ts">
import Button from '@/ui/Button.vue';
import Dialog from '@/ui/Dialog.vue';
import Field from '@/ui/Field.vue';
import Input from '@/ui/Input.vue';
import { ref } from 'vue';
import { useUserStore } from '@/stores/sctgDeskStore';
import { AddressBookApi,AbSharedAddRequest } from '@/api';
const name = ref("");
const note = ref("");

const emit = defineEmits(['add_sharedab_close', 'shared_ab_added'])

/**
 * Closes the modal by emitting the 'add_sharedab_close' event.
 *
 * @return {void}
 */
function closeModal(): void {
  emit('add_sharedab_close')
}

/**
 * Adds a new group using the GroupApi service.
 *
 * @return {void} Emits 'group_added' event upon successful addition of the group.
 */
function addSharedAddressBook(): void {
  const addressApi = new AddressBookApi(useUserStore().api_configuration);
  const request: AbSharedAddRequest = {
    name: name.value,
    note: note.value,
  }
  addressApi.abSharedAdd(request).then(() => {
    emit('shared_ab_added')
  })
}
</script>
