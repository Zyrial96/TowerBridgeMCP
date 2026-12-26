# TowerBridge MCP v0.13.0-rc.1

Expose selected device operations to MCP clients. Pair each endpoint with a verified host key, assign tools by role and inspect uncertain writes before repeating them.

Includes role-scoped device pairing, host file operations, document processing, recovery records and signed offline upgrade rehearsals. Hardware, keys and private deployment scripts are excluded.

### Try it

Follow the [installation and verification steps](README.md) from the extracted source. Check the SHA-256 digest against the release checksum file. This candidate has no automatic updater or hosted service.

### Before connecting real data

Keep the service on a trusted network. Pin SSH host keys independently, restrict forced commands and provision the least privileged role. Keep configuration, signing material and state outside the checkout. Reconcile uncertain writes before retrying.
