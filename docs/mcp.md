# Codex and Claude in Sillage

If you have an alert open, you can ask an agent to check which process accounted for the upload. **Share this case** gives it the evidence behind that alert, including any gaps in the record. If you’re still looking for the cause, **Agent access** lets it compare recent traffic and check for alerts across apps.

These controls are in the [desktop source build](development.md#desktop-build) for macOS and Windows. The 2.16.0 download has a separate [server for saved command runs](guide.md#let-an-agent-read-runs). That server can return program names and addresses. The workbench settings below have no effect on it.

## Client setup

The Model Context Protocol (MCP) lets the client start a small local program and call its tools. Register the program once in each client you use. Registration lets the client discover the tools. Access to your records starts off.

### Codex and Claude Code

Run the lines for the clients you use. On macOS these commands assume you put the app in `~/Applications`.

```sh
adapter="$HOME/Applications/Sillage.app/Contents/Resources/sillage_mcp.py"
codex mcp add sillage-workbench -- /usr/bin/python3 -IB "$adapter" --client codex
claude mcp add --scope user --transport stdio sillage-workbench -- /usr/bin/python3 -IB "$adapter" --client claude
```

On Windows, open PowerShell in the extracted folder alongside `Sillage.exe`. Use the Python interpreter in that folder.

```powershell
$python = (Resolve-Path .\runtime\python.exe).Path
$adapter = (Resolve-Path .\scope\sillage_mcp.py).Path
codex mcp add sillage-workbench -- $python -IB $adapter --client codex
claude mcp add --scope user --transport stdio sillage-workbench -- $python -IB $adapter --client claude
```

In a fresh session, check the registration with `codex mcp get sillage-workbench` or `claude mcp get sillage-workbench`. The commands above apply across projects. For narrower settings, see [Codex MCP configuration](https://developers.openai.com/codex/mcp/) and [Claude Code scopes](https://code.claude.com/docs/en/mcp).

### Claude Desktop

In **Settings → Developer → Edit Config**, use this configuration for an empty file. If you already have an `mcpServers` object, add only the `sillage-workbench` entry inside it. Keep your other settings and replace the example username with yours.

```json
{
  "mcpServers": {
    "sillage-workbench": {
      "command": "/usr/bin/python3",
      "args": ["-IB", "/Users/alex/Applications/Sillage.app/Contents/Resources/sillage_mcp.py", "--client", "claude-desktop"]
    }
  }
}
```

On Windows, use the two full paths from PowerShell for `command` and the script argument. Use forward slashes or double each backslash in JSON. Quit and reopen Claude Desktop to [load the local server](https://modelcontextprotocol.io/docs/develop/connect-local-servers).

## Approval

An approval covers every chat or task that uses that client connection. A client may retain results or send them to its model provider. The adapter itself makes no internet requests. These controls apply only to the workbench tools. They cannot constrain other permissions you give an agent, such as access to your files or desktop.

1. Keep monitoring active. For a saved minute, open **Review**, select the alert and choose **Saved snapshot → Share snapshot**. For current records, choose **Share this case** inside an investigation or **Settings → Agent access → Manage access** for a broader question. Choose **Enable requests** if needed.
2. Ask the client to “Call `sillage_access`, show me the code and wait.” In Sillage, select **Review** beside the request. Compare the six digits with the tool result. The client supplies its own name. Deny a request you didn’t start or a code that differs.
3. Confirm the match. For a broader question, choose **Live traffic**, **History**, **Alerts** or a combination. Read the preview, choose a duration and select **Allow**. A snapshot always hides names. Where available, app names are optional and can include personal text.
4. Ask your question in the same client. For one alert, try “Did the busiest process send its data to the largest recipient? Show which records support that conclusion.” With five minutes of history, try “Compare uploads in the first and second halves. Which apps account for the change?”

## Evidence

| Question | Tool | Limit |
| --- | --- | --- |
| What is moving now? | `sillage_live` | The latest sample, up to 20 apps and 20 open connections. Filter on an app alias for its connections. |
| When did traffic change? | `sillage_history` | The rolling 5, 15 or 60 minutes you approved. A shorter interval and offset must both fit. |
| Which rules fired? | `sillage_alerts` | Up to 30 alerts with relative age, app alias and review status. |
| What supports this finding? | `sillage_case`, `sillage_evidence` | One approved case or saved snapshot, 12 rows per page. |
| Was that unusual? | `sillage_compare` | Earlier peaks or adjacent minutes in the case. With history access, two halves of the approved period. |

[Saved snapshots](guide.md#investigate-a-saved-snapshot) require a separate approval for each alert. Ordinary case, history and alert permissions exclude them. If a client already has access, have it call `sillage_disconnect` before requesting a new code.

For a snapshot, ask “How much went to the leading recipient at the flag and afterward? How much could you attribute to the original senders?” The client can call only `sillage_case` and `sillage_evidence` for data. The first returns `kind: snapshot` and lists the available sections. The second reads those rows. Labels such as `peer-1` and `sender-1` refer only to ranks in this snapshot. A missing measurement appears as `null`. Later uploads cannot enter an existing approval.

Sillage substitutes aliases for addresses, request sources, processes and tabs. App aliases are consistent during a traffic approval. A case has its own aliases. The tools omit packet contents, URL paths, raw alert text and exact timestamps. They cannot start a probe, change a rule, run a command or mark an alert reviewed.

A transfer counts at the end of its sample. Physical counters measure device traffic and socket counters attribute observed bytes to apps. Adding those totals double-counts traffic. The history comparison reports a change only when physical samples cover at least 90% of each half. A busy interval with more than 12,000 socket readings omits the app breakdown.

## Ending access

Use the toolbar’s cable button to review recent activity, **Revoke** one approval or **Turn off** all access. The client can call `sillage_disconnect` to end its own connection. Closing or changing the shared case ends its approval. Closing the workbench window revokes all approvals even when recording continues in the background.

A request expires after two minutes. An approval ends after 5, 15 or 30 minutes or 60 reads, whichever comes first. With no active approval, the listener shuts down after five idle minutes. Pausing, clearing history, changing retention or restarting Sillage also ends access. Revocation cannot recall results the client already received.

To remove the registration, use `codex mcp remove sillage-workbench`, `claude mcp remove --scope user sillage-workbench`, or delete just the `sillage-workbench` entry in Claude Desktop and restart it.
