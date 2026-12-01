-- The audit export reads each table in (created_at, guid) order after a stored position
-- (docs/design-audit-export.md).
CREATE INDEX index_audit_conn_event_created_guid ON audit_conn_event (created_at, guid);
CREATE INDEX index_audit_file_created_guid ON audit_file (created_at, guid);
CREATE INDEX index_audit_login_created_guid ON audit_login (created_at, guid);
CREATE INDEX index_audit_alarm_created_guid ON audit_alarm (created_at, guid);
CREATE INDEX index_audit_console_created_guid ON audit_console (created_at, guid);
CREATE INDEX index_audit_clipboard_created_guid ON audit_clipboard (created_at, guid);
