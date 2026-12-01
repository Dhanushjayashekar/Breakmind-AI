# Security policy

## Supported versions

The current 2.0 open-source preview is the intended target for security fixes. It is a local lab and private cloud pilot foundation, not a production-approved multi-tenant service. No guaranteed response SLA is offered.

## Reporting a vulnerability

Use the repository's GitHub Security tab → Report a vulnerability (private vulnerability reporting must be enabled by the maintainer). If unavailable, contact the maintainer through a verified private channel; do not post exploit details, credentials or sensitive evidence in a public issue. Include affected version, impact, minimal reproduction in an authorized local environment and suggested mitigation if available. Remove secrets and personal information.

Do not test third-party systems or production deployments without express authorization. This policy does not grant authorization to test any hosted instance.

## Release security boundaries

See SECURITY_REVIEW.md and CLOUD_DEPLOYMENT.md. Browser execution, live PostgreSQL and Google IAP verification, dependency advisory scans and independent audit remain outstanding release gates. Keep deployment private until reviewed.
