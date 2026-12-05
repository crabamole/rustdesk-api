-- Serves the open-row lookup in audit_conn_for: device, machine uuid and conn_id without parsing every open row.
CREATE INDEX index_audit_conn_event_open_link ON audit_conn_event
    (remote, (info::jsonb->>'uuid'), ((info::jsonb->>'conn_id')::bigint), created_at DESC) WHERE action = 'open';
