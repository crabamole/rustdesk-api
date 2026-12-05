import type { Ref } from 'vue';
import { Admission, type AdmissionWebhookInfo } from '@/api';
import type { RowAction } from '@/ui/RowMenu.vue';
import { useConfirm } from '@/ui/confirm';
import { useToast } from '@/ui/toast';
import { askAdmissionWebhook, resetPeerKey, setPeerAdmission, setPeerEnabled } from '@/utilities/api';

export type DeviceRef = { id: string; guid: string; admission: Admission; status: number };

const ADMISSIONS = [
    { state: Admission.Admitted, label: 'Admit', testid: 'device-admit' },
    { state: Admission.Rejected, label: 'Reject', testid: 'device-reject' },
    { state: Admission.Pending, label: 'Move to pending', testid: 'device-pending' },
];

/** Device actions shared by the device list and the device page; `after` reloads the caller's data. */
export function useDeviceActions(webhook: Ref<AdmissionWebhookInfo>, after: () => unknown) {
    const toast = useToast();
    const confirm = useConfirm();

    async function admit(id: string, admission: Admission): Promise<void> {
        if (admission === Admission.Rejected && !(await confirm({ title: 'Reject device', body: `Reject device ${id}? Nobody can connect to it.`, ok: 'Reject', danger: true }))) return;
        setPeerAdmission(id, admission)
            .then(() => { toast.ok(`Device ${id}: ${admission}`); return after(); })
            .catch((e) => toast.error(`Admission of ${id} not changed: ${e?.response?.status ?? e}`));
    }

    function askWebhook(id: string): void {
        askAdmissionWebhook(id)
            .then((result) => { toast.ok(`Webhook for ${id}: ${result}`); return after(); })
            .catch((e) => toast.error(`Webhook for ${id} not asked: ${e?.response?.status ?? e}`));
    }

    async function resetKey(id: string): Promise<void> {
        if (!(await confirm({ title: 'Reset key', body: `Reset the key of device ${id}? Its next registration sets a new key. Do this only while the device is set up again.`, ok: 'Reset key', danger: true }))) return;
        resetPeerKey(id)
            .then(() => { toast.ok(`Key of ${id} reset.`); return after(); })
            .catch((e) => toast.error(`Key of ${id} not reset: ${e?.response?.status ?? e}`));
    }

    async function setEnabled(p: DeviceRef, enabled: boolean): Promise<void> {
        if (!enabled && !(await confirm({ title: 'Disable device', body: `Disable device ${p.id}? Nobody can connect to it until it is enabled again.`, ok: 'Disable', danger: true }))) return;
        setPeerEnabled(p.guid, enabled)
            .then(() => { toast.ok(`Device ${p.id}: ${enabled ? 'enabled' : 'disabled'}`); return after(); })
            .catch((e) => toast.error(`Device ${p.id} not changed: ${e?.response?.status ?? e}`));
    }

    function admissionActions(p: DeviceRef): RowAction[] {
        return ADMISSIONS.map((a): RowAction => ({
            label: a.label, testid: a.testid, onSelect: () => admit(p.id, a.state),
            hidden: !webhook.value.device_admission || a.state === p.admission,
        }));
    }

    function moreActions(p: DeviceRef): RowAction[] {
        return [
            { label: 'Ask webhook', testid: 'device-ask-webhook', onSelect: () => askWebhook(p.id),
                hidden: !webhook.value.device_admission || !webhook.value.enabled || p.admission !== Admission.Pending },
            p.status === 0
                ? { label: 'Enable', testid: 'device-enable', onSelect: () => setEnabled(p, true) }
                : { label: 'Disable…', testid: 'device-disable', danger: true, onSelect: () => setEnabled(p, false) },
            { label: 'Reset key…', testid: 'device-reset-key', danger: true, onSelect: () => resetKey(p.id) },
        ];
    }

    return { admissionActions, moreActions };
}
