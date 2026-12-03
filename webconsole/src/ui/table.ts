import { rowSortingFeature, rowSelectionFeature, columnVisibilityFeature, createColumnHelper, type ColumnDef } from '@tanstack/vue-table';
export const tableFeatures = { rowSortingFeature, rowSelectionFeature, columnVisibilityFeature };
export type Col<T> = ColumnDef<typeof tableFeatures, T, any>;
export { createColumnHelper };
