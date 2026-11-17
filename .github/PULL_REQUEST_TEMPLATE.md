## What changed

## Why

## Security checklist
- [ ] New or changed endpoints have an explicit permission check (`require_permissions`)
- [ ] Queries are scoped to `principal.tenant_id`
- [ ] Request bodies use a `StrictModel` (`extra="forbid"`) with length limits
- [ ] No secrets, raw prompts, or PII written to logs
- [ ] Tests added for the abuse case, not just the happy path
- [ ] `THREAT_MODEL.md` updated if this adds a component, data flow, or trust boundary

## Threat model references
<!-- e.g. T-06, C-09 -->
