-- Synthetic fixtures support phone identifiers as well as email and username.
-- This changes only the synthetic source capability declaration; it enables no
-- external collection and does not alter identity-index data.
UPDATE source_registry
SET supported_identifier_kinds_json = json_insert(
        supported_identifier_kinds_json, '$[#]', 'phone'
    ),
    updated_at = strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now')
WHERE source_id = 'synthetic-fixtures'
  AND json_valid(supported_identifier_kinds_json)
  AND json_type(supported_identifier_kinds_json) = 'array'
  AND NOT EXISTS (
      SELECT 1
      FROM json_each(source_registry.supported_identifier_kinds_json)
      WHERE value = 'phone'
  );
