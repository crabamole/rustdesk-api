<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
  <Dialog open title="Update address book" @close="closeModal()">
    <div class="flex flex-col gap-3">
      <Field label="Address book name" for="name">
        <Input v-model="name" id="name" name="name" type="text" required />
      </Field>
      <Field label="Note" for="note">
        <Input v-model="note" id="note" name="note" type="text" required />
      </Field>
    </div>
    <template #footer>
      <Button @click="closeModal()">Cancel</Button>
      <Button variant="primary" @click="updateAb()">Update</Button>
    </template>
  </Dialog>
</template>

<script setup lang="ts">
import Button from '@/ui/Button.vue';
import Dialog from '@/ui/Dialog.vue';
import Field from '@/ui/Field.vue';
import Input from '@/ui/Input.vue';
import { onMounted, ref } from 'vue';
import { useUserStore } from '@/stores/sctgDeskStore';
import { AddressBookApi, AbSharedNameRequest, AbProfile } from '@/api';
const name = ref("");
const note = ref("");

const props = withDefaults(defineProps<{
    uuid: string;
}>(),
    {
        uuid: ''
    })

const emit = defineEmits(['update_ab_edit_close', 'ab_updated'])

onMounted(() => {
  const addressBookApi = new AddressBookApi(useUserStore().api_configuration);
  addressBookApi.abShared().then((response) => {
    response.data.data.forEach((ab:AbProfile) => {
      if (ab.guid === props.uuid) {
        name.value = ab.name;
        note.value = ab.note;
      }
    })
  })
})
/**
 * Closes the modal by emitting the 'add_group_close' event.
 *
 * @return {void}
 */
function closeModal(): void {
  emit('update_ab_edit_close')
}

/**
 * Updates a new group using the GroupApi service.
 *
 * @return {void} Emits 'group_updated' event upon successful update of the group.
 */
function updateAb(): void {
  const addressBookApi = new AddressBookApi(useUserStore().api_configuration);
  const request = {
    guid: props.uuid,
    name: name.value,
    note: note.value
  } as AbSharedNameRequest;
  addressBookApi.abSharedName(request).then(() => {
    emit('ab_updated')
  })

}
</script>
