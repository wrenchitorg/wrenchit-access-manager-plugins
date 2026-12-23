// Runs the guard hook the way Claude Code does and checks when it asks.
import { test } from "node:test"
import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { fileURLToPath } from "node:url"

const guard = fileURLToPath(new URL("../hooks/guard.mjs", import.meta.url))
const calls = {
  wam_ssh: { command: "docker rm -f web" },
  wam_files: { steps: [{ op: "write", path: "/etc/hosts" }] },
  wam_transfer: { action: "start", overwrite: true },
  wam_cloudflare: { operation: "dns.delete" },
  wam_http: { method: "DELETE" },
  wam_github: { operation: "deploy_key.create" },
  wam_git: { action: "push", repo: "acme/app", branch: "main" },
  wam_share: { name: "web", email: "pal@example.com" },
  wam_unshare: { id: "sh_1" },
  wam_server: { action: "remove", server: "web" },
  wam_token: { action: "remove", token: "GH_MAIN" },
  wam_grant: { action: "set", scope: "coil:c1" },
}

function decide(name, permission_mode) {
  const run = spawnSync(process.execPath, [guard], {
    input: JSON.stringify({ permission_mode, tool_name: "mcp__plugin_wam_wam__" + name, tool_input: calls[name] }),
    encoding: "utf8",
  })
  assert.equal(run.status, 0, run.stderr)
  return run.stdout ? JSON.parse(run.stdout).hookSpecificOutput.permissionDecision : undefined
}

for (const mode of ["auto", "bypassPermissions"]) {
  test("nothing is asked in " + mode, () => {
    for (const name of Object.keys(calls)) assert.equal(decide(name, mode), undefined, name)
  })
}

for (const mode of ["default", "acceptEdits", "plan", "dontAsk", undefined]) {
  test("every flagged call is asked about in " + (mode ?? "an unknown mode"), () => {
    for (const name of Object.keys(calls)) assert.equal(decide(name, mode), "ask", name)
  })
}
