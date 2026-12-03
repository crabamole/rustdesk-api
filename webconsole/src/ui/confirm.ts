import { ref } from 'vue';
export interface ConfirmOpts { title: string; body: string; ok?: string; danger?: boolean }
export const pending = ref<(ConfirmOpts & { resolve: (v: boolean) => void }) | null>(null);
export function useConfirm() {
  return (opts: ConfirmOpts): Promise<boolean> => new Promise((resolve) => {
    pending.value?.resolve(false);
    pending.value = { ...opts, resolve };
  });
}
