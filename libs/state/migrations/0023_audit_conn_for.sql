-- The connection a file, clipboard or alarm record belongs to (docs/design-console-activity.md):
-- same device, machine uuid and conn_id, the latest open at or before the record, and not
-- closed before it. Linked when read; no column stores the link.
CREATE FUNCTION audit_conn_for(dev bytea, dev_uuid text, conn bigint, at timestamptz) RETURNS bytea
LANGUAGE sql STABLE AS $$
    SELECT l.guid FROM (
        SELECT o.guid FROM audit_conn_event o
        WHERE o.action = 'open' AND o.remote = dev AND o.info::jsonb->>'uuid' = dev_uuid
          AND (o.info::jsonb->>'conn_id')::bigint = conn AND o.created_at <= at
        ORDER BY o.created_at DESC, o.guid DESC LIMIT 1
    ) l
    WHERE NOT EXISTS (SELECT 1 FROM audit_conn_event c
        WHERE c.conn_guid = l.guid AND c.action = 'close' AND c.created_at < at)
$$;
