<!--
=========================================================
* © 2024 Ronan LE MEILLAT for SCTG Development
=========================================================
This website use:
- Vite, Vue3, FontAwesome 6, TailwindCss 3
- And many others
-->
<template>
    <div class="grid grid-cols-1 gap-3 md:grid-cols-2">
        <SettingsSection title="OS" testid="dashboard-os">
            <div class="mx-auto w-full max-w-sm"><canvas id="peersChart"></canvas></div>
        </SettingsSection>
        <SettingsSection title="CPUs" testid="dashboard-cpus">
            <div class="mx-auto w-full max-w-sm"><canvas id="cpusChart"></canvas></div>
        </SettingsSection>
    </div>
</template>

<script setup lang="ts">
import { nextTick, onMounted, onBeforeUnmount, watch } from 'vue';
import SettingsSection from '@/ui/SettingsSection.vue';
import { useTheme } from '@/ui/theme';
import { useUserStore } from '@/stores/sctgDeskStore';
import { PeerApi } from '@/api';
import { Chart, registerables, ChartItem, ChartConfiguration } from 'chart.js';

Chart.register(...registerables);

function token(name: string): string {
    return `rgb(${getComputedStyle(document.documentElement).getPropertyValue(`--${name}`).trim().split(/\s+/).join(',')})`;
}

function seriesColors(): string[] {
    return ['accent', 'ok', 'warn', 'danger', 'idle', 'muted', 'fg'].map(token);
}

let osChart: Chart | null = null;
let cpuChart: Chart | null = null;
let osData: number[] | null = null;
let cpuData: { labels: string[]; values: number[] } | null = null;

const { mode } = useTheme();

/**
 * Draws both charts from the loaded data, with colours read from the current theme tokens.
 */
function render(): void {
    osChart?.destroy();
    cpuChart?.destroy();
    osChart = cpuChart = null;
    const colors = seriesColors();
    const text = token('fg');
    const grid = token('line');
    const edge = token('panel');
    Chart.defaults.color = text;
    Chart.defaults.borderColor = grid;
    const osCanvas = document.getElementById('peersChart') as ChartItem | null;
    if (osData && osCanvas) {
        osChart = new Chart(osCanvas, {
            type: 'pie',
            data: {
                labels: ['Windows', 'Linux', 'Mac', 'Android', 'Others'],
                datasets: [{ data: osData, backgroundColor: colors, borderColor: edge }]
            },
            options: { plugins: { legend: { labels: { color: text } } } },
        } as ChartConfiguration);
    }
    const cpuCanvas = document.getElementById('cpusChart') as ChartItem | null;
    if (cpuData && cpuCanvas) {
        cpuChart = new Chart(cpuCanvas, {
            type: 'polarArea',
            data: {
                labels: cpuData.labels,
                datasets: [{ data: cpuData.values, backgroundColor: colors, borderColor: edge }]
            },
            options: {
                plugins: { legend: { display: false } },
                scales: { r: { grid: { color: grid }, angleLines: { color: grid }, ticks: { color: text, backdropColor: 'transparent' } } },
            }
        } as ChartConfiguration);
    }
}

/**
 * Loads the count of peers per platform.
 */
function loadPeersCounts(): void {
    const peerApi = new PeerApi(useUserStore().api_configuration);
    Promise.all([
        peerApi.peersCount("windows"),
        peerApi.peersCount("linux"),
        peerApi.peersCount("mac"),
        peerApi.peersCount("android"),
        peerApi.peersCount("all")
    ]).then((responses) => {
        const [windows, linux, mac, android, all] = responses.map((r) => r.data.total);
        osData = [windows, linux, mac, android, all - windows - linux - mac - android];
        render();
    }).catch((error) => {
        console.error(error);
    });
}

/**
 * Loads the total count of peers for each CPU.
 */
function loadCpus(): void {
    const peerApi = new PeerApi(useUserStore().api_configuration);
    peerApi.peersCpus().then((response) => {
        const cpus = response.data;
        cpuData = { labels: cpus.map((cpu) => cpu.cpu), values: cpus.map((cpu) => cpu.total) };
        render();
    }).catch((error) => {
        console.error(error);
    });
}

watch(mode, () => nextTick(render));

onMounted(() => {
    loadPeersCounts();
    loadCpus();
});

onBeforeUnmount(() => {
    osChart?.destroy();
    cpuChart?.destroy();
});
</script>

<!-- Add "scoped" attribute to limit CSS to this component only -->
<style scoped></style>