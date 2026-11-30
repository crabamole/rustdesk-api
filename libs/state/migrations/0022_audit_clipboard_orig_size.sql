-- Device → viewer clipboard text (rustdesk docs/design-clipboard-device-to-viewer.md): the size on
-- the device before its size limit, and whether the text was cut. Viewer → device rows keep NULL/false.
ALTER TABLE audit_clipboard ADD COLUMN orig_size bigint,
    ADD COLUMN truncated boolean NOT NULL DEFAULT false;
