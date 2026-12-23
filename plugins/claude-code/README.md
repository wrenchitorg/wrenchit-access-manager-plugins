# WAM plugin for Claude Code

Lets Claude Code use servers, Cloudflare tokens and API secrets that Wrenchit Access Manager (WAM) policy permits for your Wrenchit account. You sign in once with the same Wrenchit OIDC login used by WrenchitCode; WAM applies the credentials upstream and Claude only ever sees scrubbed output.

## Install

```bash
claude plugin marketplace add wrenchitorg/wrenchit-access-manager-plugins
```

```bash
claude plugin install wam@wrenchit
```

Then in any session run `/wam:login`.

**On a server, over SSH, or anywhere without a browser:** `/wam:login` gives you a link instead of opening one. Open it on any device and sign in. Your browser then tries to open an address starting with `http://localhost:14555/auth/callback?code=` and may say it can't connect; copy that whole address and paste it back to Claude. The code in it works once, for ten minutes, and only for the sign-in that made the link.
 Requires Node 18+ (no npm install needed; the server has zero dependencies).

## What you get

| Tool | Purpose |
| --- | --- |
| `wam_login` / `wam_logout` / `wam_whoami` | Wrenchit sign-in (PKCE, client `wrenchitcode-cli`, callback on `localhost:14555`) |
| `wam_refs` | what policy lets this account use: SSH servers, Cloudflare and GitHub tokens, HTTP secrets, and who lent what |

Read-only tools. Each refuses anything that changes something before it is sent, so they are safe to allow without a prompt (see below):

| Tool | Purpose |
| --- | --- |
| `wam_read` | list, stat and read files on a permitted server; no commands |
| `wam_transfer_status` | plan a folder before copying it, or check a running transfer |
| `wam_cloudflare_read` | Cloudflare operations that read (`*.list`, `*.get`, `token.verify`, `user.get`, raw GET) |
| `wam_github_read` | one GitHub REST GET with a permitted token |
| `wam_shares` | who a server or token is lent to, and what was lent to you |
| `wam_grants` | folders, and what each WrenchitCode coil, chat or project may use |

Tools that change something:

| Tool | Purpose |
| --- | --- |
| `wam_ssh` | run non-interactive commands on a permitted server |
| `wam_files` | batched commands and file reads, writes, edits and patches on a permitted server |
| `wam_transfer` | copy, move, download or upload files and folders of any size; server to server runs inside WAM |
| `wam_cloudflare` | curated Cloudflare API operations with a permitted token |
| `wam_github` | GitHub REST calls, and deploy keys made on a permitted server |
| `wam_git` | clone, pull or push a GitHub repo on a permitted server or this machine |
| `wam_share` / `wam_unshare` | lend a server or token to another Wrenchit account by email, or take it back |
| `wam_server` | test, rename or remove one of your servers |
| `wam_token` | test or remove a Cloudflare or GitHub token |
| `wam_grant` | folders and per-coil, per-chat or per-project grants |
| `wam_http` | brokered HTTP call with an injected secret (direct mode only, see below) |

No tool takes a credential, and none changes a server's host, user, command policy or allowed commands: adding a server or token and changing its policy stay in WrenchitCode (Settings > Access).

`wam_git` uses the short-lived git remote WAM hands out for one repository. That remote is itself a credential, so the plugin never shows it to Claude: git gets it for a single command, the checkout keeps the normal `github.com` address as its origin, and the output is scrubbed. While git runs on a server, an administrator of that server could see the remote in the process list; it works for that one repository only and lapses an hour after its last use. Pushes go only to the branches your GitHub token allows in WrenchitCode (Settings > Connectors > GitHub). For a server that must pull by itself, with no Claude involved, make a deploy key with `wam_github` instead.

Slash commands: `/wam:login`, `/wam:refs [environment]`, `/wam:logout`.

Outside auto mode and skipped permissions, a `PreToolUse` hook asks you to confirm destructive SSH commands (including command steps in `wam_files`), `wam_files` writes into system paths, `wam_transfer` calls that move or overwrite, Cloudflare and GitHub deletes, deploy keys, git pushes, brokered DELETE requests, and every share, unshare, rename, removal and grant change. It never auto-approves: every other WAM call goes through your normal Claude Code permission settings.

## Working unattended

In auto mode and with `--dangerously-skip-permissions`, the hook asks nothing: not for destructive commands, pushes, shares or removals. In auto mode Claude Code still checks each call itself, unless an allow rule already covers it. To have no checks there either, allow the whole plugin with `"mcp__plugin_wam_wam"` in `permissions.allow`.

WAM always refuses changes to passwords, users, SSH keys and sign-in settings. It does **not** refuse other destructive commands on a server whose policy is `review` or `full`: `rm -rf`, `docker volume rm` or `drop database` will run. Give servers you care about an `allowlist` policy, and keep backups.

## Fewer permission prompts

The plugin cannot approve its own tools. To stop being asked for the read-only ones, add them to `permissions.allow` in `~/.claude/settings.json`:

```json
{
  "permissions": {
    "allow": [
      "mcp__plugin_wam_wam__wam_whoami",
      "mcp__plugin_wam_wam__wam_refs",
      "mcp__plugin_wam_wam__wam_read",
      "mcp__plugin_wam_wam__wam_transfer_status",
      "mcp__plugin_wam_wam__wam_cloudflare_read",
      "mcp__plugin_wam_wam__wam_github_read",
      "mcp__plugin_wam_wam__wam_shares",
      "mcp__plugin_wam_wam__wam_grants"
    ]
  }
}
```

Leave the changing tools out of that list. A command through `wam_ssh` is still judged like any other change, even when the command only reads, because the plugin cannot tell from the outside; use `wam_read` for looking at files.

## How it reaches WAM

By default the tools call the Wrenchit router at `https://ai.wrenchit.net/v1/access/*` with your identity token. The router holds the WAM service token and forwards as your account, exactly like the WrenchitCode app does. WAM itself is never exposed publicly.

**Direct mode** for operators on the WAM host or over an SSH tunnel: set `WAM_URL` (e.g. `http://127.0.0.1:7980`) and `WAM_INTERNAL_TOKEN`, optionally `WAM_ACTOR=<account sub>`. No sign-in is needed and `wam_http` becomes available. Configure these as `env` on the MCP server in your settings, or export them before launching Claude Code.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `WRENCHIT_IDENTITY_URL` | `https://auth.wrenchit.net` | OIDC issuer |
| `WRENCHIT_ROUTER_URL` | `https://ai.wrenchit.net/v1` | Wrenchit router |
| `WRENCHIT_CALLBACK_PORT` | `14555` | loopback callback port (must match the client's registered redirect URI) |
| `WAM_PLUGIN_AUTH_FILE` | `~/.config/wrenchit/wam-claude/auth.json` | where the session is stored (mode 0600) |
| `WAM_URL`, `WAM_INTERNAL_TOKEN`, `WAM_ACTOR` | unset | direct mode |

## Notes

- Port 14555 is shared with the WrenchitCode desktop app and CLI. If one of them is running, sign in by pasting the address back, as on a server.
- The router does not broker arbitrary HTTP calls yet, so `wam_http` works in direct mode only.
- Refresh tokens rotate on every use and a replay revokes the family, so the plugin persists the new token before using it. Do not copy `auth.json` between machines.
