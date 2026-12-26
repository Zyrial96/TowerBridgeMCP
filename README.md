# TowerBridge MCP

Expose selected device operations to MCP clients. Pair each endpoint with a verified host key, assign tools by role and inspect uncertain writes before repeating them.

**Source preview · 0.13.0-rc.1** · [Deutsch](GUIDE.de.md) · [Release notes](CHANGELOG.md)

## Run the local check

Use Python 3.13, Go 1.26 or newer and a POSIX shell. Run from the repository root. The bootstrap test creates temporary credentials, starts a loopback service, checks denied and authorized requests, then stops the service.

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python -m pip check
.venv/bin/python -m unittest -v test_bootstrap test_pair_device test_roles test_recovery test_update
(cd agent && go test ./...)
```

Run `.venv/bin/python -m unittest discover` for the wider suite. The catalog check uses local port 8764. Use it only in an isolated environment with the port free.

## Pair an observer

```sh
umask 077
export TOWERBRIDGE_CONFIG="$(mktemp -d)/config"
export TOWERBRIDGE_STATE="$(dirname "$TOWERBRIDGE_CONFIG")/state"
mkdir -m 700 "$TOWERBRIDGE_STATE"
.venv/bin/python pair_device.py --config "$TOWERBRIDGE_CONFIG" init
```

Keep these directories private. Start with the observer role and the summary operation. Provision a forced-command endpoint separately, verify its SSH fingerprint independently and follow the [pairing and revocation guide](PAIRING.md). Use [role profiles](ACCESS.md) to add access one device at a time. Review [recovery](RECOVERY.md) and [signed updates](UPDATES.md) before enabling writes.

## Scope

Server and document service 0.13.0 work with agent 0.11.0. [Compatibility and optional Android builds](COMPATIBILITY.md) describe the source layout. The TV network range is a documentation placeholder. Configure and review local policy before any hardware use. The voice client and backend, household automation, host-specific scheduled actions, live host tests and operator deployment scripts are excluded. The public scheduler rejects run and retry requests. The Compose file describes the service topology and expects operator-provided configuration.

## Security and contributions

Keep the service on a trusted network. Pin SSH host keys independently, restrict forced commands and provision the least privileged role. Keep configuration, signing material and state outside the checkout. Reconcile uncertain writes before retrying.

Read the [security policy](SECURITY.md) before connecting real data. See [contributing](CONTRIBUTING.md) for checks and review requirements.

## License

Original code is provided under the [MIT License](LICENSE). See [third-party notices](THIRD_PARTY.md) for separately licensed components.
