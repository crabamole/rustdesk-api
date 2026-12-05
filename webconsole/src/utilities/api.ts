/*!
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
*/

import { Configuration, SoftwareApi, UserApi, UserListResponse } from "@/api";
import { GroupApi, Group, PeerApi, Peer, PeerDetail, Admission, AdmissionWebhookInfo } from '@/api';
import { AuditApi, AuditConnDetail, AuditConnLog, AuditExportResponse, AuditExportSettingsUpdate, AuditRetentionResponse, AuditRetentionUpdate, ExportTestResult, Overview } from '@/api';
import { useUserStore } from "@/stores/sctgDeskStore";

/**
 * The base path for the API.
 * This is the origin of the current window if it is localhost, otherwise it is the origin of the current window.
 * This is need for development purposes.
 */
export const basePath = window.location.origin == "http://localhost:5173" ? "http://127.0.0.1:21114" : window.location.origin;

/** One page of a list endpoint; `total` counts every match. */
export interface Page<T> {
    total: number;
    data: T[];
}

function page<T>(request: Promise<{ data: { total: number, data: T[] } }>): Promise<Page<T>> {
    return request.then((response) => ({ total: response.data.total, data: response.data.data }))
        .catch((error) => {
            console.error(error);
            return { total: 0, data: [] as T[] };
        });
}

/** One page of users ordered by name; `q` matches the name or email. */
export function listUsers(current: number, pageSize: number, q = ""): Promise<Page<UserListResponse>> {
    return page(new UserApi(useUserStore().api_configuration).users(current, pageSize, undefined, undefined, q || undefined));
}

/** One page of groups ordered by name; `q` matches the name. */
export function listGroups(current: number, pageSize: number, q = ""): Promise<Page<Group>> {
    return page(new GroupApi(useUserStore().api_configuration).groups(current, pageSize, q || undefined));
}

/** A choice in a search-backed select. */
export interface Option {
    value: string;
    label: string;
}

/** Up to 50 groups matching `q`, valued by name as user requests expect. */
export function searchGroupNames(q: string): Promise<Option[]> {
    return listGroups(1, 50, q).then((page) => page.data.map((g) => ({ value: g.name, label: g.name })));
}

/** One page of devices ordered by ID; `q` matches the ID or hostname, `admission` is 0 pending, 1 admitted, 2 rejected. */
export function listPeers(current: number, pageSize: number, q = "", admission?: number, online?: boolean, status?: number): Promise<Page<Peer>> {
    return page(new PeerApi(useUserStore().api_configuration).peerList(current, pageSize, status, admission, q || undefined, online));
}

/** One device for the device page (design-console-devices.md); rejects with status 404 for an unknown ID. */
export function getPeer(id: string): Promise<PeerDetail> {
    return new PeerApi(useUserStore().api_configuration).peerDetail(id).then((r) => r.data);
}

/** Enables or disables the device with `guid`; a disabled device accepts no connection. */
export function setPeerEnabled(guid: string, enabled: boolean): Promise<unknown> {
    const api = new PeerApi(useUserStore().api_configuration);
    return enabled ? api.deviceEnable(guid) : api.deviceDisable(guid);
}

/** Sets the admission state of device `id` (design-device-admission.md). */
export function setPeerAdmission(id: string, admission: Admission): Promise<unknown> {
    return new PeerApi(useUserStore().api_configuration).peerAdmission({ admission }, id);
}

/** Lets device `id` take a new key at its next registration (design-device-key-change.md). */
export function resetPeerKey(id: string): Promise<unknown> {
    return new PeerApi(useUserStore().api_configuration).peerResetKey(id);
}

/**
 * Retrieves the server version.
 * 
 * @return {Promise<string>} A promise that resolves with the server version.
 */
export function getServerVersion(): Promise<string> {
    const configuration = new Configuration({ basePath: basePath });
    const softwareApi = new SoftwareApi(configuration);
    return new Promise<string>((resolve, reject) => {
        softwareApi.softwareVersion().then((response) => {
            if (response.status == 200) {
                resolve(response.data.server);
            }
            else {
                resolve("");
            }
        }).catch((error) => {
            console.error(error);
            resolve("");
        });
    });
}

/** Asks the admission webhook about pending device `id` now; resolves to its stored result. */
export function askAdmissionWebhook(id: string): Promise<string> {
    return new PeerApi(useUserStore().api_configuration).peerAdmissionCheck(id).then((r) => (r.data as { result: string }).result);
}

/** Whether a webhook is set, its URL and its public key. */
export function getAdmissionWebhook(): Promise<AdmissionWebhookInfo> {
    return new PeerApi(useUserStore().api_configuration).admissionWebhookInfo().then((r) => r.data);
}

/** Audit retention: days every log is kept, the default and the last purge (design-audit-retention.md). */
export function getAuditRetention(): Promise<AuditRetentionResponse> {
    return new AuditApi(useUserStore().api_configuration).auditRetentionGet().then((r) => r.data);
}

export function setAuditRetention(update: AuditRetentionUpdate): Promise<AuditRetentionResponse> {
    return new AuditApi(useUserStore().api_configuration).auditRetentionPut(update).then((r) => r.data);
}

/** Audit export settings, state and position (design-audit-export.md). */
export function getOverview(): Promise<Overview> {
    return new AuditApi(useUserStore().api_configuration).overview().then((r) => r.data);
}

export function getAuditExport(): Promise<AuditExportResponse> {
    return new AuditApi(useUserStore().api_configuration).auditExportGet().then((r) => r.data);
}

export function saveAuditExportSettings(settings: AuditExportSettingsUpdate): Promise<AuditExportResponse> {
    return new AuditApi(useUserStore().api_configuration).auditExportSettingsPut(settings).then((r) => r.data);
}

/** `from`: `continue`, `now` or an RFC 3339 time. */
export function startAuditExport(from: string): Promise<AuditExportResponse> {
    return new AuditApi(useUserStore().api_configuration).auditExportStart({ from }).then((r) => r.data);
}

export function stopAuditExport(): Promise<AuditExportResponse> {
    return new AuditApi(useUserStore().api_configuration).auditExportStop().then((r) => r.data);
}

export function testAuditExport(): Promise<ExportTestResult> {
    return new AuditApi(useUserStore().api_configuration).auditExportTest().then((r) => r.data);
}

export interface ConnFilters { device?: string; connType?: number; user?: string; viewer?: string; from?: number; to?: number }

/** Connections, newest first; `device`, `user`, `viewer` are LIKE patterns; `from`/`to` Unix seconds. */
export function listAuditConns(current: number, pageSize: number, f: ConnFilters): Promise<Page<AuditConnLog>> {
    return new AuditApi(useUserStore().api_configuration).auditsConn(
        current, pageSize, undefined, f.device, f.connType, f.user, f.viewer,
        f.from === undefined ? undefined : String(f.from), f.to === undefined ? undefined : String(f.to))
        .then((r) => ({ total: r.data.total, data: r.data.data }));
}

/** One connection with its records (design-console-activity.md); rejects with status 404 for an unknown guid. */
export function getAuditConn(guid: string): Promise<AuditConnDetail> {
    return new AuditApi(useUserStore().api_configuration).auditsConnDetail(guid).then((r) => r.data);
}
