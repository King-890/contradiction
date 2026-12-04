# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x / 2.x | Yes |

## Reporting a Vulnerability

Please report security issues privately by emailing `ugantsharma772@gmail.com` or opening a private GitHub Security Advisory rather than a public issue.

## Security Design Guarantees

- **Mutation Probing**: `contradict_mutate_diff` runs exclusively inside an isolated temporary directory with strict path-traversal containment (`resolveContainedPath`), never mutating the active workspace.
- **Rules File Backdoor Defense**: Scans instruction and IDE settings files for invisible zero-width, bidirectional override, and Unicode Tag characters (`U+E0000–U+E007F`) as well as silent auto-approval flags.
- **Non-Destructive Adapters**: All cross-IDE/CLI configuration updates use marker-fenced blocks and timestamped backups under `~/.contradiction/backups/`.
