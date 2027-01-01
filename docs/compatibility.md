# Sillage compatibility

## Beta upgrades

Each `1.0.0-beta.N` is a prerelease. Commands, agent tools and storage formats can change between betas. Release notes must list supported upgrade paths, incompatible changes and any steps you need to take.

An older app may be unable to read history a newer one has converted. If you need a way back, finish any recorded runs and quit Sillage before [upgrading](guide.md#upgrade-sillage). Keep a private copy of the whole data folder, including the recovery journal. Clearing history leaves backups intact.

- macOS uses `~/Library/Application Support/MacScope`.
- Windows uses `%LOCALAPPDATA%\Sillage`.

## Guarantees for 1.x

You can upgrade directly from any stable 1.x release to a later 1.x release on the same supported computer and account. Downgrades fall outside this guarantee.

| What you use | What an update must preserve |
| --- | --- |
| Local history | Retained readings, alert snapshots and recorded runs remain readable. Retention and privacy settings carry forward. [Time and size limits](guide.md#coverage-and-privacy) still apply. |
| [Command line](guide.md#compare-runs) | Documented commands, flags and exit statuses keep their meanings, including how `run --fail-on-new` handles a failed command. |
| [Workbench MCP](mcp.md) and [saved runs MCP](guide.md#let-an-agent-read-runs) | Existing tool names and valid arguments keep working under the same access rules. Restarting Sillage ends workbench approvals. The separately registered runs server retains read access to saved runs. |
| Machine-readable output | CLI JSON, [trace exports](guide.md#link-a-run-to-a-trace), MCP results and [versioned diagnostics](development.md#companion-diagnostics-for-developers-and-agents) retain documented field names, types, units and meanings, including when values can be absent or null. Clients should ignore additional fields. |
| Browser extensions | Site Inspector and Precision each work with the desktop and helper from the same download after [setup](guide.md#set-up-site-inspector). Each extension has its own version. Mixing releases is unsupported. |

An upgrade must never broaden an approval, enable optional sharing or grant debugger access. Sharing a [saved snapshot](guide.md#investigate-a-saved-snapshot) still requires separate permission for that alert.

For automation, use the documented interfaces. SQLite tables, recovery files, internal messages, terminal text and CSV column order can change. Updated [network ownership data](development.md#recorded-runs) can change the company shown for a saved address.

## Version numbers

Sillage uses [Semantic Versioning](https://semver.org/) for the desktop and its bundled interfaces. After `1.0.0`, choose the largest increment required by any change.

| Change | Version increment |
| --- | --- |
| Compatible bug fixes only | Patch |
| Compatible addition or deprecation | Minor, reset patch to zero |
| Incompatible change, such as removing a command or changing a field’s units | Major, reset minor and patch to zero |

Announce deprecations and alternatives in the release notes. Keep deprecated interfaces working until the next major version. Include migration instructions with any breaking release.

## First stable release

Publish `1.0.0` only when the same commit passes every check below. A known defect that silently loses readings, misattributes traffic or exposes unapproved data blocks release. Record the commit, platforms, Actions runs, measured results and remaining limitations in the release notes.

1. **Installation and upgrades.** Run both [push and manual CI](../.github/workflows/ci.yml). Test the [desktop packages](development.md#desktop-releases) on Intel and Apple silicon Macs and on Windows x64 and ARM64. Check a clean install and an upgrade from the last beta. Compare retained records and settings. Verify that a failed migration leaves the original data recoverable.
2. **Sampling and history.** Pass both [five-minute sampling tests](development.md#build-and-test) on each target, one with the writer blocked and one [with populated history](#populated-history-test).
3. **Recovery.** [Interrupt the writer](../tests/test_history_recovery.py) with readings in the recovery journal. After restart, each valid, unexpired reading must appear exactly once. Cleared or expired records must stay gone.
4. **Integrations and permissions.** Verify the documented commands, exit statuses and machine-readable results against synthetic examples. Keep those examples for later releases. Check that Site Inspector leaves ambiguous bytes unassigned and Precision counts each completed response once across tabs sharing a connection. Test both MCP servers independently. Confirm that expiry, revocation and restart end workbench access and that a client cannot read a snapshot without approval for that alert.
5. **Distribution.** Verify the three ZIPs and their checksums from one successful build run. Match the version, download links and instructions to the tested revision. State the [signing status](signing.md#publishing) for each platform.

### Populated history test

On macOS and Windows, CI starts the second run with [seven days of synthetic readings](../qa/closing/populated.py) and the [process and connection tables at capacity](guide.md#coverage-and-privacy). For five minutes the window stays minimized with menu bar or tray rates off, TCP traffic flowing and the disk under load. New records must displace older ones in both tables without an injected lock.

- **Sampling.** The mean interval must be at most 3.15 seconds and the longest at most 4.5 seconds. Every interval must include the test transfer.
- **Live graph.** Observe updates without refreshing. Match each sample in order to both saved rates in whole bytes per second. A Windows runner with only virtual adapters can verify how the graph marks missing rates and when it updates. Verify numeric rates on a host with physical counters. The [timing limits](../qa/closing/sampling.py) allow at most 12 seconds between updates. Measure age using the underlying sample timestamp. The median must stay at or below 1.5 seconds and the 95th percentile at or below 2 seconds.
- **History.** Check for each reading twice a second through a separate read-only connection. Allow one second for timestamp truncation. Any delay over 12 seconds fails the test, even if every reading eventually arrives.
