"""Names vulture reports as unused although they are used (an allowlist).

This module is never imported; vulture treats every name in it as used.
Regenerate candidates with `vulture --make-whitelist`.
"""

# TypedDict keys: read and written via string subscripts (`entry["remoteUser"]`), which vulture
# does not connect to the class attributes.
# agent_sandbox/devcontainer.py: MetadataEntry
remoteUser
containerUser
remoteEnv
userEnvProbe
onCreateCommand
updateContentCommand
postCreateCommand
postStartCommand
postAttachCommand
privileged
capAdd
securityOpt
entrypoint
# agent_sandbox/engine.py: Inspected*
Status
StartedAt
User
Labels
Privileged
CapAdd
Volumes
Source
Subnet
Id
Image
State
HostConfig
Mounts
IPAM
Subnets

# agent_sandbox/engine.py: tarfile.TarInfo attribute, read by TarFile.addfile.
_.mtime

# pytest: hooks, module-level marks and autouse fixtures are found by name.
pytest_addoption
pytest_collection_modifyitems
pytestmark
engine_mode
fake_dns

# tools/import_contracts.py: import-linter loads the contract from pyproject.toml
# (`contract_types`) and uses its interface.
TreeVisibilityContract
type_name
_.render_broken_contract
