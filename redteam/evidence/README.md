# Evidence Registry (P1-2)

`evidence_registry.py` stores bridge-owned evidence that is not an HTTP
exchange: raw TCP transcripts, command output, finding references and other
bounded observations.

- The server computes SHA-256 over the submitted bytes; an optional
  `declared_sha256` must match or the record is rejected.
- Transcripts are capped at 64 KiB. The module stores the hash, a bounded
  redacted excerpt (max 4000 characters) and provenance metadata, never the
  raw transcript.
- `Authorization`, `Cookie`, `Set-Cookie`, password/token/secret/api-key lines,
  JSON fields and URL query parameters are masked in the excerpt.
- A host must already belong to the scan/campaign (`redteam_campaign_sync`).
- The MCP tool is `redteam_register_evidence`; capability rows cite the result
  as `evidence:<evidence_id>` and remain `claimed` until operator confirmation.

The `evidence` table is created by `redteam/vulnkb/schema.sql`.
