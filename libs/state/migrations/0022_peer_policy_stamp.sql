-- The policy stamp (strategy modified_at) a device reported in its last heartbeat, so the console
-- can tell whether the device has the current device policy (design-console-devices.md).
ALTER TABLE peer ADD COLUMN policy_modified_at bigint;
