-- Channel-level labels keep a platform and the specific feed/forum channel distinct.
-- Each discovered candidate can be assessed as a separately governed collection channel.
ALTER TABLE source_candidates ADD COLUMN channel_name TEXT;
ALTER TABLE source_registry ADD COLUMN channel_name TEXT;
ALTER TABLE source_discovery_candidates ADD COLUMN channel_name TEXT;
