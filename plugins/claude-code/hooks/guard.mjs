// PreToolUse guard for the WAM tools. Reads the pending call on stdin and asks
// the user to confirm calls that destroy something: destructive SSH commands
// (including command steps in a wam_files batch), file writes into system
// paths, Cloudflare and GitHub deletes, git pushes, brokered DELETE requests, and every
// call that changes who may use what: sharing, revoking, removing or renaming
// a server or token, and folders and grants.
//
// In auto mode and with permissions skipped it asks nothing, so an agent can
// work unattended; Claude Code's own rules and WAM's policy still apply there.
//
// It never answers "allow": a call it does not flag gets no decision, so the
// user's own permission settings and prompts apply as they would without this
// hook. The regexes below are a convenience, not a security boundary; policy
// enforcement stays in WAM. Server-side enforcement of the `review` command
// policy (a signed approval WAM checks itself) is still to do.
let raw = ""
process.stdin.setEncoding("utf8")
process.stdin.on("data", (c) => (raw += c))
process.stdin.on("end", () => {
  let input
  try {
    input = JSON.parse(raw)
  } catch {
    return process.exit(0)
  }
  const tool = String(input.tool_name ?? "")
  const args = input.tool_input ?? {}

  // Unattended modes: the user chose not to be stopped, so nothing is asked.
  if (["auto", "bypassPermissions"].includes(input.permission_mode)) return process.exit(0)

  const reasons = []

  const destructive = new RegExp(
    [
      String.raw`\brm\b[^\n;|&]*\s(-[a-z]*[rRf][a-z]*|--recursive|--force)\b`,
      String.raw`\bfind\b[^\n;|&]*\s(-delete\b|-exec(dir)?\s+(\S*/)?(rm|shred|truncate|dd)\b)`,
      String.raw`\b(mkfs(\.\w+)?|wipefs|shred|fdisk|sfdisk|parted)\b`,
      String.raw`\bdd\b[^\n;|&]*\b(if|of)=`,
      String.raw`\b(shutdown|reboot|halt|poweroff)\b`,
      String.raw`\bsystemctl\s+(stop|disable|mask|kill)\b`,
      String.raw`\bdocker\s+(rm|rmi|kill|system\s+prune|volume\s+(rm|prune)|container\s+(rm|prune)|image\s+(rm|prune))\b`,
      String.raw`\bkill\s+-(9|KILL)\b|\bpkill\b|\bkillall\b`,
      String.raw`\b(iptables|ip6tables|ufw|nft)\b`,
      String.raw`\b(chmod|chown|chgrp)\s+(-[a-zA-Z]*R|--recursive)\b`,
      String.raw`\b(userdel|passwd)\b|\bcrontab\s+-r\b`,
      String.raw`>\s*&?\s*\/(etc|boot|usr|root|var\/spool\/cron)\/`,
      String.raw`\btruncate\b|\bdrop\s+(table|database|schema)\b`,
      String.raw`\bgit\s+(push\s+[^\n;|&]*(--force|-f\b|--delete|:)|reset\s+--hard|clean\s+-[a-z]*f)`,
    ].join("|"),
    "i",
  )
  const systemPath = /^(\/(etc|boot|usr|root|bin|sbin|lib|lib64|var\/spool\/cron)\/|.*\/\.ssh\/)/

  if (/wam_ssh$/.test(tool)) {
    const commands = [...(Array.isArray(args.commands) ? args.commands : []), ...(args.command ? [args.command] : [])].join("\n")
    if (destructive.test(commands)) reasons.push("runs a destructive command")
  }

  if (/wam_files$/.test(tool)) {
    const steps = Array.isArray(args.steps) ? args.steps : []
    const commands = steps.filter((s) => s?.op === "command").map((s) => String(s.command ?? "")).join("\n")
    if (destructive.test(commands)) reasons.push("runs a destructive command")
    const writes = steps.filter((s) => ["write", "edit", "patch", "put", "mkdir", "remove"].includes(s?.op) && systemPath.test(String(s.path ?? "")))
    if (writes.length > 0) reasons.push(`changes system files (${writes.map((s) => s.path).join(", ")})`)
  }

  if (/wam_transfer$/.test(tool)) {
    if (args.action === "move") reasons.push(`moves ${args.from?.path ?? "files"}, removing the source once it is copied`)
    if (args.overwrite) reasons.push("replaces files at the destination that differ")
    if (args.to?.server && systemPath.test(String(args.to?.path ?? "") + "/")) reasons.push(`writes into a system path (${args.to.path})`)
  }

  if (/wam_cloudflare$/.test(tool)) {
    const op = String(args.operation ?? "")
    const method = String(args.method ?? "GET").toUpperCase()
    if (/\.delete$/.test(op) || (op === "request" && method === "DELETE")) reasons.push(`deletes through Cloudflare (${op})`)
  }

  if (/wam_github$/.test(tool)) {
    const op = String(args.operation ?? "request")
    if (op !== "request") reasons.push(`${op === "deploy_key.create" ? `puts a new deploy key for ${args.repo ?? "a repo"} on ${args.server ?? "a server"}` : `removes a deploy key from ${args.repo ?? "a repo"}`}`)
    if (op === "request" && String(args.method ?? "GET").toUpperCase() === "DELETE") reasons.push(`deletes through GitHub (${args.path ?? ""})`)
  }

  if (/wam_git$/.test(tool) && args.action === "push") reasons.push(`pushes to ${args.repo ?? "a repo"}, branch ${args.branch ?? "?"}`)

  if (/wam_share$/.test(tool)) {
    const kind = args.kind ?? "ssh"
    const list = (value, none) => (Array.isArray(value) && value.length ? value.join(", ") : none)
    const limits = {
      ssh: [`commands: ${args.commandPolicy ?? "the owner's own policy"}${args.commandPolicy === "allowlist" ? ` (${list(args.allowCommands, "none")})` : ""}`, `files: ${args.files ?? "read"}`],
      cloudflare: [`operations: ${list(args.allowOperations, "all the token's own")}`],
      github: [`repos: ${list(args.repos, "all the token's own")}`, `access: ${args.access ?? "read"}`],
      http: [`hosts: ${list(args.allowHosts, "all the secret's own")}`],
    }[kind] ?? []
    limits.push(`expires: ${args.expires ?? "never"}`)
    reasons.push(`lends ${kind} ${args.name ?? "?"} to ${args.email ?? "?"} (${limits.join(", ")})`)
  }
  if (/wam_unshare$/.test(tool)) reasons.push(`revokes share ${args.id ?? "?"}`)
  if (/wam_server$/.test(tool) && args.action === "remove") reasons.push(`deletes the server ${args.server ?? "?"} and its stored credential for good`)
  if (/wam_server$/.test(tool) && args.action === "rename") reasons.push(`renames the server ${args.server ?? "?"} to "${args.newName ?? ""}"`)
  if (/wam_token$/.test(tool) && args.action === "remove") reasons.push(`deletes the ${args.kind ?? ""} token ${args.token ?? "?"} for good`)
  if (/wam_grant$/.test(tool)) reasons.push(`changes ${args.scope ? `what ${args.scope} may use` : `the folder ${args.name ?? args.id ?? "?"}`} (${args.action ?? "?"})`)

  if (/wam_http$/.test(tool) && String(args.method ?? "GET").toUpperCase() === "DELETE") reasons.push("sends a DELETE request with an injected secret")

  if (reasons.length === 0) return process.exit(0) // no decision: the normal permission flow applies
  const permissionDecisionReason = `WAM guard: this call ${reasons.join(" and ")}. Confirm to proceed.`
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason } }))
  process.exit(0)
})
