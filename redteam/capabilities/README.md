# M6 Capability Catalog / Gap Broker

`catalog.json` is the operator-maintained structured list of red-team capabilities exposed to the ARTEX MCP bridge. It separates two states:

- `available`: maps to a live bridge tool that the Agent may call.
- `missing`: the capability is recognized but needs operator provisioning (binary, MCP, dictionary, credentials, node). The Agent must not pretend it exists.

The bridge exposes:

- `redteam_capabilities`: filter the catalog by keyword/category/status.
- `redteam_request_capability`: check a capability and append an auditable request to `state/requests.jsonl` (gitignored). A missing capability returns `operator_action_required`; it does not download or install anything.

This is the AI-plans / structured-library layer: the Agent may discover and request capabilities, while an operator-run supply-chain process remains responsible for approving, verifying, installing and registering new tools or data.

## M6 Phase 2: operator-controlled artifact sync

`sync_capabilities.py` is the deterministic supply-chain entry point. It only reads artifacts listed in the operator-owned `artifacts.json` (gitignored), downloads from HTTPS or copies a local `file` source, verifies SHA-256, safely extracts (`zip`, `tar.gz`, or single `file`), installs into a versioned directory, records provenance, and supports rollback.

It does not register an executable adapter automatically. After installing an artifact, the operator still has to add the adapter/tool to the bridge or worker image and update the capability catalog; the Agent continues to use structured tools rather than raw downloads.

```powershell
$py = 'redteam\.venv\Scripts\python.exe'
Copy-Item redteam\capabilities\artifacts.example.json redteam\capabilities\artifacts.json

# list / inspect operator-approved artifacts and active versions
& $py redteam\capabilities\sync_capabilities.py list
& $py redteam\capabilities\sync_capabilities.py status

# show latest Agent capability requests mapped to needed artifacts
& $py redteam\capabilities\sync_capabilities.py plan

# install one allowlisted artifact (use --dry-run first; demo-pack is the built-in smoke test)
& $py redteam\capabilities\sync_capabilities.py fetch demo-pack --dry-run
& $py redteam\capabilities\sync_capabilities.py fetch demo-pack

# roll back to the previous installed version
& $py redteam\capabilities\sync_capabilities.py rollback demo-pack
```

The example manifest contains a local `demo-pack` smoke-test artifact only. To add a real data/tool pack, copy its entry shape into `artifacts.json`:

```json
{
  "id": "seclists",
  "version": "2025.1",
  "format": "zip",
  "sha256": "<64 lowercase hex SHA-256>",
  "source": {"type": "url", "url": "https://<approved-mirror>/SecLists-2025.1.zip"}
}
```

Rules enforced by the sync tool: manifest allowlist only, HTTPS for URLs, mandatory SHA-256, no archive path traversal/symlinks/special files, maximum artifact size, versioned install directory, atomic state update, rollback pointer. The Agent never gets a raw URL/install primitive.

`state/` is local runtime data and is ignored by Git.
