<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
  <Dialog open title="Update group" @close="closeModal()">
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
      <Button variant="primary" @click="updateGroup()">Update</Button>
    </template>
  </Dialog>
</template>

<script setup lang="ts">
import Button from '@/ui/Button.vue';
import Dialog from '@/ui/Dialog.vue';
import Field from '@/ui/Field.vue';
import Input from '@/ui/Input.vue';
import { useToast } from '@/ui/toast';
import { onMounted, ref } from 'vue';
import { useUserStore } from '@/stores/sctgDeskStore';
import { GroupApi, UpdateGoupRequest } from '@/api';
const toast = useToast();
const name = ref("");
const note = ref("");

const props = withDefaults(defineProps<{
    uuid: string;
}>(),
    {
        uuid: ''
    })

const emit = defineEmits(['update_group_close', 'group_updated'])

onMounted(() => {
  const groupApi = new GroupApi(useUserStore().api_configuration);
  groupApi.groupGet(props.uuid).then((response) => {
    name.value = response.data.name;
    note.value = response.data.note;
  })
})
/**
 * Closes the modal by emitting the 'add_group_close' event.
 *
 * @return {void}
 */
function closeModal(): void {
  emit('update_group_close')
}

/**
 * Updates a new group using the GroupApi service.
 *
 * @return {void} Emits 'group_updated' event upon successful update of the group.
 */
function updateGroup(): void {
  const groupApi = new GroupApi(useUserStore().api_configuration);
  const request: UpdateGoupRequest = {
    guid: props.uuid,
    name: name.value,
    note: note.value,
    allowed_incomings: [],
    allowed_outgoings: [],
  }
  groupApi.groupUpdate(request).then(() => {
    emit('group_updated')
  }).catch(() => {
    toast.error("Failed to update group: another group may have this name");
  })
}
</script>
