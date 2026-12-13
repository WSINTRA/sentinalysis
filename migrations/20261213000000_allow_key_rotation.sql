-- `name` is a label, not an identity: a key's identity is its `agent_id`
-- and `key_id`. Rotating a key keeps two rows for the same agent (the new
-- key, and the old one until it is revoked), so the name may repeat.
ALTER TABLE api_keys DROP CONSTRAINT IF EXISTS api_keys_name_key;
