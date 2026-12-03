import { ref } from 'vue';
export interface ToastItem { id: number; tone: 'ok' | 'danger'; text: string }
export const toasts = ref<ToastItem[]>([]);
let next = 1;
function push(tone: ToastItem['tone'], text: string, ms: number): void {
  const id = next++;
  toasts.value.push({ id, tone, text });
  setTimeout(() => { toasts.value = toasts.value.filter((t) => t.id !== id); }, ms);
}
export function useToast() {
  return { ok: (text: string) => push('ok', text, 3000), error: (text: string) => push('danger', text, 8000) };
}
