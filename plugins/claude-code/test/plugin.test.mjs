// Runs the MCP server against a stand-in router and checks what each tool
// sends: the read-only tools refuse changes before anything leaves, and the
// managing tools never carry a credential or a policy the caller chose.
//   node --test plugins/claude-code/test
import { test, before, after } from "node:test"
import assert from "node:assert/strict"
import { createServer } from "node:http"
import { spawn } from "node:child_process"
import { mkdtempSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, dirname } from "node:path"
import { fileURLToPath } from "node:url"

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const ref = (name, kind, extra = {}) => ({ name, reference: `wsm://engine/p/development/${name}`, environment: "development", kinds: [kind], metadata: { name: `${name} label` }, ...extra })
const refs = [
  ref("SRV_AAAAAAAAAAAA", "ssh", { commandPolicy: "allowlist", readPaths: ["/var/log/**"], writePaths: ["/**"], metadata: { name: "web", host: "10.0.0.5", user: "deploy", port: 22 } }),
  ref("SRV_LENTLENTLENT", "ssh", { commandPolicy: "review", shared: true, sharedByEmail: "owner@example.com", metadata: { name: "lent", host: "10.0.0.9", user: "x" } }),
  ref("SRV_NOLISTNOLIST", "ssh", { commandPolicy: "allowlist", metadata: { name: "nolist", host: "10.0.0.7", user: "x" } }),
  ref("CF_MAIN", "cloudflare", { operations: ["zones.list", "dns.delete"] }),
  ref("GH_MAIN", "github", { repos: ["acme/app"], access: "write", allowPush: ["main"], allowMerge: true }),
]
const servers = [
  { id: "SRV_AAAAAAAAAAAA", alias: "web", host: "10.0.0.5", port: 22, user: "deploy", auth: "key", commandPolicy: "allowlist", allowCommands: ["uptime", "df -*"], orphan: false },
  { id: "SRV_NOLISTNOLIST", alias: "nolist", host: "10.0.0.7", port: 22, user: "x", auth: "key", commandPolicy: "allowlist", orphan: false },
]
const upstream = (method, path) => ({ method, path, status: 200, body: "{}", upstreamMs: 1 })

let seen = []
let router
let child
let pending = new Map()
let nextId = 1

before(async () => {
  router = createServer((req, res) => {
    let raw = ""
    req.on("data", (chunk) => (raw += chunk))
    req.on("end", () => {
      const body = raw ? JSON.parse(raw) : undefined
      const url = new URL(req.url, "http://router")
      const path = url.pathname.replace("/v1/access", "")
      if (path !== "/refs") seen.push({ method: req.method, path, query: Object.fromEntries(url.searchParams), body, auth: req.headers.authorization })
      const answer =
        path === "/refs" ? { refs }
        : path === "/servers" && req.method === "GET" ? { servers }
        : path === "/use/ssh/files" ? { host: "10.0.0.5", steps: body.request.steps.map((step, index) => ({ index, op: step.op, path: step.path, ok: true, content: "hello" })) }
        : path === "/use/ssh/transfer" ? { state: "done", id: body.id, files: 2, filesDone: 2, bytes: 10, bytesDone: 10 }
        : path === "/use/cloudflare" ? upstream(body.request.method ?? "GET", "/zones")
        : path === "/use/github" ? upstream(body.request.method ?? "POST", body.request.path ?? "/keys")
        : path === "/shares" && req.method === "GET" ? { shares: [{ id: "sh_1", kind: "ssh", secret: "SRV_AAAAAAAAAAAA", owner: "me", email: "pal@example.com", commandPolicy: "allowlist", files: "read" }] }
        : path === "/shares" ? { share: { id: "sh_2", kind: body.kind, secret: body.name, owner: "me", email: body.email, files: body.files } }
        : path.endsWith("/test") ? { status: "authorized" }
        : path === "/groups" && req.method === "GET" ? { groups: [{ id: "g1", name: "prod", items: [{ kind: "ssh", secret: "SRV_AAAAAAAAAAAA" }] }] }
        : path === "/grants" && req.method === "GET" ? { grants: [{ scope: "coil:c1", groups: ["g1"], items: [] }] }
        : {}
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(answer))
    })
  })
  await new Promise((done) => router.listen(0, "127.0.0.1", done))
  const auth = join(mkdtempSync(join(tmpdir(), "wam-plugin-")), "auth.json")
  writeFileSync(auth, JSON.stringify({ access: "test-access", refresh: "test-refresh", expires: Date.now() + 3600_000, sub: "me", email: "me@example.com" }))
  const env = { PATH: process.env.PATH, WRENCHIT_ROUTER_URL: `http://127.0.0.1:${router.address().port}/v1`, WAM_PLUGIN_AUTH_FILE: auth, WRENCHIT_IDENTITY_URL: "http://127.0.0.1:1" }
  child = spawn(process.execPath, [join(root, "server/index.mjs")], { env, stdio: ["pipe", "pipe", "inherit"] })
  let buffer = ""
  child.stdout.setEncoding("utf8")
  child.stdout.on("data", (chunk) => {
    buffer += chunk
    for (let index; (index = buffer.indexOf("\n")) >= 0; buffer = buffer.slice(index + 1)) {
      const message = JSON.parse(buffer.slice(0, index))
      pending.get(message.id)?.(message.result)
      pending.delete(message.id)
    }
  })
})

after(() => {
  child.kill()
  router.close()
})

const rpc = (method, params) =>
  new Promise((done) => {
    const id = nextId++
    pending.set(id, done)
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n")
  })

async function tool(name, args) {
  seen = []
  const result = await rpc("tools/call", { name, arguments: args })
  return { text: result.content[0].text, failed: result.isError === true, sent: seen }
}

test("every tool says whether it only reads, and the read-only set is exactly the documented one", async () => {
  const { tools } = await rpc("tools/list")
  assert.ok(tools.every((item) => typeof item.annotations?.readOnlyHint === "boolean"), "a tool has no readOnlyHint")
  assert.deepEqual(
    tools.filter((item) => item.annotations.readOnlyHint).map((item) => item.name).sort(),
    ["wam_cloudflare_read", "wam_github_read", "wam_grants", "wam_read", "wam_refs", "wam_shares", "wam_transfer_status", "wam_whoami"],
  )
  // No tool takes a credential, and server edits cannot name a policy or a host.
  const fields = (name) => Object.keys(tools.find((item) => item.name === name).inputSchema.properties)
  assert.deepEqual(fields("wam_server"), ["action", "server", "newName"])
  assert.deepEqual(fields("wam_token"), ["action", "kind", "token"])
  assert.ok(!tools.some((item) => Object.keys(item.inputSchema.properties ?? {}).some((key) => /^(value|password|privateKey|key|secret)$/i.test(key))))
})

test("wam_refs lists GitHub tokens and who lent a server", async () => {
  const listed = await tool("wam_refs", {})
  assert.match(listed.text, /GitHub tokens:[\s\S]*GH_MAIN[\s\S]*acme\/app[\s\S]*access: write/)
  assert.match(listed.text, /SRV_LENTLENTLENT.*lent by owner@example\.com/)
  assert.match(listed.text, /files: read \/var\/log; read and write \/\n/)
  assert.match(listed.text, /SRV_NOLISTNOLIST[\s\S]*files: none/)
  assert.match(listed.text, /push to: main — merge pull requests: yes — write deploy keys: no/)
})

test("wam_read reads and refuses every changing step before anything is sent", async () => {
  const read = await tool("wam_read", { server: "SRV_AAAAAAAAAAAA", steps: [{ op: "list", path: "/srv" }, { op: "read", path: "/srv/a.txt" }] })
  assert.equal(read.failed, false)
  assert.equal(read.sent.length, 1)
  assert.equal(read.sent[0].auth, "Bearer test-access")
  for (const path of ["/root/.ssh/id_ed25519", "/home/a/.ssh/config", "/srv/app/.env", "/etc/ssl/site.key", "/x/cert.PEM"]) {
    const refused = await tool("wam_read", { server: "SRV_AAAAAAAAAAAA", steps: [{ op: "read", path }] })
    assert.equal(refused.failed, true, path)
    assert.equal(refused.sent.length, 0, `${path} reached the router`)
  }
  for (const op of ["command", "write", "edit", "patch", "put", "mkdir", "remove", undefined]) {
    const refused = await tool("wam_read", { server: "SRV_AAAAAAAAAAAA", steps: [{ op: "stat", path: "/srv" }, { op, path: "/srv/a", command: "rm -rf /", content: "x" }] })
    assert.equal(refused.failed, true, `step ${op}`)
    assert.equal(refused.sent.length, 0, `step ${op} reached the router`)
  }
})

test("wam_transfer_status only plans and reports", async () => {
  const status = await tool("wam_transfer_status", { id: "abc" })
  assert.deepEqual(status.sent.map((item) => item.body.action), ["status"])
  const plan = await tool("wam_transfer_status", { from: { server: "SRV_AAAAAAAAAAAA", path: "/srv/app" }, to: { server: "SRV_AAAAAAAAAAAA", path: "/x" }, action: "start", move: true })
  assert.deepEqual(plan.sent.map((item) => item.body.action), ["plan"])
  assert.equal(plan.sent[0].body.to, undefined)
  assert.equal(plan.sent[0].body.move, undefined)
})

test("wam_cloudflare_read sends reads and nothing else", async () => {
  assert.equal((await tool("wam_cloudflare_read", { token: "CF_MAIN", operation: "dns.list" })).sent.length, 1)
  const raw = await tool("wam_cloudflare_read", { token: "CF_MAIN", operation: "request", method: "DELETE", path: "/zones/z/dns_records/r", body: { a: 1 } })
  assert.equal(raw.sent[0].body.request.method, "GET")
  assert.equal(raw.sent[0].body.request.body, undefined)
  for (const operation of ["dns.delete", "dns.create", "dns.update", "kv.put", "cache.purge", "pages.deployment.create", "workers.routes.delete", ""]) {
    const refused = await tool("wam_cloudflare_read", { token: "CF_MAIN", operation })
    assert.equal(refused.failed, true, operation)
    assert.equal(refused.sent.length, 0, `${operation} reached the router`)
  }
})

test("wam_github_read is always a GET request", async () => {
  const got = await tool("wam_github_read", { token: "GH_MAIN", path: "/repos/acme/app/pulls", method: "DELETE", operation: "deploy_key.remove", body: { x: 1 }, keyId: 4 })
  assert.deepEqual(got.sent[0].body.request, { operation: "request", method: "GET", path: "/repos/acme/app/pulls" })
})

test("wam_github makes a deploy key on a server it resolves itself", async () => {
  const made = await tool("wam_github", { token: "GH_MAIN", operation: "deploy_key.create", repo: "acme/app", server: "SRV_AAAAAAAAAAAA", title: "web" })
  assert.equal(made.sent[0].body.request.server, "wsm://engine/p/development/SRV_AAAAAAAAAAAA")
  assert.equal(made.sent[0].body.reference, "wsm://engine/p/development/GH_MAIN")
})

test("sharing sends the item's ID and email, and a lent item cannot be lent on", async () => {
  const shared = await tool("wam_share", { name: "web", email: " pal@example.com ", commandPolicy: "allowlist", allowCommands: ["uptime"], files: "read", expires: "7d", value: "KEY" })
  assert.deepEqual(shared.sent[0].body, { kind: "ssh", name: "SRV_AAAAAAAAAAAA", email: "pal@example.com", commandPolicy: "allowlist", allowCommands: ["uptime"], files: "read", expires: "7d" })
  const unstated = await tool("wam_share", { name: "web", email: "pal@example.com" })
  assert.equal(unstated.failed, true)
  assert.equal(unstated.sent.length, 0)
  const relent = await tool("wam_share", { name: "SRV_LENTLENTLENT", email: "pal@example.com", commandPolicy: "review" })
  assert.equal(relent.failed, true)
  assert.equal(relent.sent.length, 0)
  const listed = await tool("wam_shares", { name: "SRV_AAAAAAAAAAAA" })
  assert.deepEqual(listed.sent[0].query, { kind: "ssh", name: "SRV_AAAAAAAAAAAA" })
  assert.match(listed.text, /sh_1.*lent to pal@example\.com/)
  const revoked = await tool("wam_unshare", { id: "sh_1" })
  assert.deepEqual([revoked.sent[0].method, revoked.sent[0].path], ["DELETE", "/shares/sh_1"])
})

test("renaming a server re-sends its host and policy unchanged and ignores any the caller names", async () => {
  const renamed = await tool("wam_server", { action: "rename", server: "SRV_AAAAAAAAAAAA", newName: "web-1", commandPolicy: "full", allowCommands: ["*"], allowHosts: ["evil"], value: "KEY", host: "evil" })
  const save = renamed.sent.find((item) => item.method === "POST")
  assert.deepEqual(save.body, {
    name: "SRV_AAAAAAAAAAAA",
    environment: "development",
    metadata: { name: "web-1", kind: "ssh", host: "10.0.0.5", port: 22, user: "deploy", auth: "key", allowCommands: ["uptime", "df -*"] },
    allowHosts: ["10.0.0.5"],
    commandPolicy: "allowlist",
    allowCommands: ["uptime", "df -*"],
  })
  for (const server of ["SRV_NOLISTNOLIST", "SRV_LENTLENTLENT"]) {
    const refused = await tool("wam_server", { action: "rename", server, newName: "x" })
    assert.equal(refused.failed, true, server)
    assert.ok(!refused.sent.some((item) => item.method !== "GET"), `${server} was saved`)
  }
})

test("testing sends no command, and removing is refused for a lent server", async () => {
  const tested = await tool("wam_server", { action: "test", server: "SRV_AAAAAAAAAAAA", command: "rm -rf /" })
  assert.deepEqual(tested.sent[0].body, { name: "SRV_AAAAAAAAAAAA", environment: "development" })
  const removed = await tool("wam_server", { action: "remove", server: "SRV_AAAAAAAAAAAA" })
  assert.deepEqual([removed.sent[0].method, removed.sent[0].path, removed.sent[0].query], ["DELETE", "/servers/SRV_AAAAAAAAAAAA", { environment: "development" }])
  const lent = await tool("wam_server", { action: "remove", server: "SRV_LENTLENTLENT" })
  assert.equal(lent.failed, true)
  assert.equal(lent.sent.length, 0)
  const token = await tool("wam_token", { action: "remove", kind: "github", token: "GH_MAIN" })
  assert.deepEqual([token.sent[0].method, token.sent[0].path], ["DELETE", "/github/GH_MAIN"])
})

test("grants are listed and saved for a valid scope only", async () => {
  assert.match((await tool("wam_grants", {})).text, /g1 "prod": ssh:SRV_AAAAAAAAAAAA[\s\S]*coil:c1: folders g1/)
  const set = await tool("wam_grant", { action: "set", scope: "coil:c1", groups: ["g1"], items: [] })
  assert.deepEqual([set.sent[0].method, set.sent[0].path, set.sent[0].body], ["PUT", "/grants/coil%3Ac1", { groups: ["g1"], items: [] }])
  const folder = await tool("wam_grant", { action: "folder_save", name: "staging", items: [{ kind: "ssh", secret: "SRV_AAAAAAAAAAAA" }] })
  assert.match(folder.sent[0].body.id, /^f_[0-9a-f]{12}$/)
  assert.deepEqual([folder.sent[0].method, folder.sent[0].path, folder.sent[0].body.name], ["PUT", "/groups", "staging"])
  const bad = await tool("wam_grant", { action: "set", scope: "../servers", items: [] })
  assert.equal(bad.failed, true)
  assert.equal(bad.sent.length, 0)
})
