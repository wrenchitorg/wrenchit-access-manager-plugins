// Runs wam_git end to end: a stand-in router serves a real repository over
// git's own HTTP backend, behind a ticket, and runs "server" commands in a
// real shell. Checks that the work happens and that the ticket never shows.
//   node --test plugins/claude-code/test
import { test, before, after } from "node:test"
import assert from "node:assert/strict"
import { createServer } from "node:http"
import { execFileSync, spawn, spawnSync } from "node:child_process"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { startCommand } from "../server/git.mjs"

const root = dirname(dirname(fileURLToPath(import.meta.url)))
// The shell standing in for the server's; Debian and Ubuntu use dash.
const SH = process.env.WAM_TEST_SHELL ?? "sh"
const TICKET = "SECRETticket0123456789abcdefghijklmnopqrstuv"
const work = mkdtempSync(join(tmpdir(), "wam-git-test-"))
const posix = (path) => (process.platform === "win32" ? execFileSync("cygpath", ["-u", path], { encoding: "utf8" }).trim() : path)
const gitEnv = { ...process.env, HOME: work, USERPROFILE: work, GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.com", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.com" }
const git = (cwd, ...args) => execFileSync("git", args, { cwd, env: gitEnv, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim()
const refs = [
  { name: "SRV_A", reference: "wsm://engine/p/development/SRV_A", environment: "development", kinds: ["ssh"], metadata: { name: "web" } },
  { name: "GH_ACME", reference: "wsm://engine/p/development/GH_ACME", environment: "development", kinds: ["github"], repos: ["acme/*"], access: "write" },
]

let router
let child
let seed
let tickets = []
let commands = []
const pending = new Map()
let nextId = 1

function serveGit(req, res, body, url) {
  const cgi = spawnSync("git", ["http-backend"], {
    input: body,
    maxBuffer: 1 << 26,
    env: {
      ...gitEnv,
      GIT_PROJECT_ROOT: join(work, "hub"),
      GIT_HTTP_EXPORT_ALL: "1",
      REMOTE_USER: "test",
      PATH_INFO: url.pathname.replace(`/v1/access/git/${TICKET}`, ""),
      QUERY_STRING: url.search.slice(1),
      REQUEST_METHOD: req.method,
      CONTENT_TYPE: req.headers["content-type"] ?? "",
      CONTENT_LENGTH: String(body.length),
      HTTP_CONTENT_ENCODING: req.headers["content-encoding"] ?? "",
      GIT_PROTOCOL: req.headers["git-protocol"] ?? "",
    },
  })
  const split = cgi.stdout.indexOf("\r\n\r\n")
  const headers = Object.fromEntries(cgi.stdout.subarray(0, split).toString().split("\r\n").map((line) => line.split(/: (.*)/s).slice(0, 2)))
  const status = Number.parseInt(headers.Status ?? "200", 10)
  delete headers.Status
  res.writeHead(status, headers).end(cgi.stdout.subarray(split + 4))
}

before(async () => {
  const bare = join(work, "hub", "acme", "app.git")
  mkdirSync(bare, { recursive: true })
  git(bare, "init", "--bare", "-b", "main")
  seed = join(work, "seed")
  mkdirSync(seed)
  git(seed, "init", "-b", "main")
  writeFileSync(join(seed, "a.txt"), "one")
  git(seed, "add", ".")
  git(seed, "commit", "-m", "first commit")
  git(seed, "push", bare, "main")

  router = createServer((req, res) => {
    const chunks = []
    req.on("data", (chunk) => chunks.push(chunk))
    req.on("end", () => {
      const raw = Buffer.concat(chunks)
      const url = new URL(req.url, "http://router")
      if (url.pathname.startsWith("/v1/access/git/")) return serveGit(req, res, raw, url)
      const body = JSON.parse(raw.toString() || "{}")
      const json = (value, status = 200) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value))
      if (url.pathname === "/v1/access/refs") return json({ refs })
      if (url.pathname === "/v1/access/use/github/git") {
        tickets.push(body)
        return json({ repo: body.repo, write: body.write, path: `/v1/access/git/${TICKET}/${body.repo}.git` })
      }
      if (url.pathname === "/v1/access/use/ssh") {
        commands.push(body.request.command)
        // Not spawnSync: the shell talks to this same router while it runs.
        const shell = spawn(SH, ["-c", body.request.command.replace("nohup sh ", `nohup ${SH} `)], { env: gitEnv, stdio: ["ignore", "pipe", "pipe"] })
        let stdout = ""
        let stderr = ""
        shell.stdout.on("data", (chunk) => (stdout += chunk))
        shell.stderr.on("data", (chunk) => (stderr += chunk))
        return shell.on("close", (exitCode) => json({ exitCode, stdout, stderr }))
      }
      json({ message: "unexpected" }, 404)
    })
  })
  await new Promise((done) => router.listen(0, "127.0.0.1", done))
  const auth = join(work, "auth.json")
  writeFileSync(auth, JSON.stringify({ access: "a", refresh: "r", expires: Date.now() + 3600_000, sub: "me" }))
  child = spawn(process.execPath, [join(root, "server/index.mjs")], {
    env: { ...gitEnv, WRENCHIT_ROUTER_URL: `http://127.0.0.1:${router.address().port}/v1`, WAM_PLUGIN_AUTH_FILE: auth, WAM_URL: "", WAM_INTERNAL_TOKEN: "" },
    stdio: ["pipe", "pipe", "inherit"],
  })
  let buffer = ""
  child.stdout.setEncoding("utf8").on("data", (chunk) => {
    buffer += chunk
    for (let index; (index = buffer.indexOf("\n")) >= 0; buffer = buffer.slice(index + 1)) {
      const message = JSON.parse(buffer.slice(0, index))
      pending.get(message.id)?.(message.result)
    }
  })
})

after(() => {
  child.kill()
  router.close()
})

async function wamGit(args) {
  tickets = []
  commands = []
  const result = await new Promise((done) => {
    const id = nextId++
    pending.set(id, done)
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "wam_git", arguments: args } }) + "\n")
  })
  const text = result.content[0].text
  assert.ok(!text.includes(TICKET), `the ticket was shown: ${text}`)
  return { text, failed: result.isError === true }
}

function filesWith(folder, needle) {
  return readdirSync(folder, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath ?? entry.path, entry.name))
    .filter((file) => readFileSync(file).includes(needle))
}

const commitUpstream = (name) => {
  writeFileSync(join(seed, name), name)
  git(seed, "add", ".")
  git(seed, "commit", "-m", `add ${name}`)
  git(seed, "push", join(work, "hub", "acme", "app.git"), "main")
}

for (const place of ["server", "this machine"]) {
  const server = place === "server" ? "web" : undefined
  const checkout = join(work, server ? (process.platform === "win32" ? "on server" : "it's on server") : "local copy")
  const path = server ? posix(checkout) : checkout

  test(`clones, pulls and pushes on ${place}, leaving no ticket behind`, async () => {
    const cloned = await wamGit({ action: "clone", repo: "https://github.com/acme/app.git", server, path })
    assert.equal(cloned.failed, false, cloned.text)
    assert.match(cloned.text, /branch: main[\s\S]*commit: \w+ /)
    assert.equal(tickets[0].write, false)
    assert.equal(git(checkout, "config", "remote.origin.url"), "https://github.com/acme/app.git")

    commitUpstream(server ? "b.txt" : "c.txt")
    const pulled = await wamGit({ action: "pull", repo: "acme/app", server, path })
    assert.equal(pulled.failed, false, pulled.text)
    assert.ok(existsSync(join(checkout, server ? "b.txt" : "c.txt")))

    git(checkout, "commit", "--allow-empty", "-m", "from here")
    const branch = server ? "wcode/server" : "wcode/local"
    const pushed = await wamGit({ action: "push", repo: "acme/app", server, path, branch })
    assert.equal(pushed.failed, false, pushed.text)
    assert.equal(tickets[0].write, true)
    assert.equal(git(join(work, "hub", "acme", "app.git"), "rev-parse", branch), git(checkout, "rev-parse", "HEAD"))

    commitUpstream(server ? "d.txt" : "e.txt")
    const diverged = await wamGit({ action: "pull", repo: "acme/app", server, path })
    assert.equal(diverged.failed, true, "a diverged branch must not be merged")
    assert.equal(git(checkout, "log", "-1", "--format=%s"), "from here")

    const other = await wamGit({ action: "pull", repo: "acme/other", server, path })
    assert.equal(other.failed, true)
    assert.match(other.text, /does not have acme\/other as its origin/)

    assert.deepEqual(filesWith(checkout, TICKET), [])
  })
}

test("a job that ended reports once and leaves no folder on the server", async () => {
  const failed = await wamGit({ action: "clone", repo: "acme/missing", server: "web", path: posix(join(work, "missing")) })
  assert.equal(failed.failed, true)
  const id = /wam-git-([0-9a-f]{24})/.exec(commands[0])[1]
  const again = await wamGit({ action: "status", server: "web", id })
  assert.match(again.text, /already reported/)
})

test("a path is never read as shell", async () => {
  const marker = join(work, "injected")
  await wamGit({ action: "clone", repo: "acme/app", server: "web", path: `${posix(work)}/x'; touch '${posix(marker)}'; '$(touch ${posix(marker)})` })
  assert.equal(existsSync(marker), false)
})

test("bad requests are refused before WAM is asked for a remote", async () => {
  for (const args of [
    { action: "clone", repo: "app", path: "/srv/app" },
    { action: "clone", repo: "acme/..", path: "/srv/app" },
    { action: "clone", repo: "acme/app" },
    { action: "clone", repo: "acme/app", path: "srv/app", server: "web" },
    { action: "clone", repo: "acme/app", path: "/srv/app", branch: "--upload-pack=x", server: "web" },
    { action: "push", repo: "acme/app", path: "/srv/app" },
    { action: "pull", repo: "acme/app", path: "/srv/app", branch: "dev" },
    { action: "clone", repo: "other/app", path: "/srv/app" },
    { action: "status", server: "web", id: "../../etc" },
    { action: "reset", repo: "acme/app", path: "/srv/app" },
  ]) {
    const refused = await wamGit(args)
    assert.equal(refused.failed, true, JSON.stringify(args))
    assert.equal(tickets.length + commands.length, 0, JSON.stringify(args))
  }
})

test("the remote sits past the part of a command WAM's audit line keeps", () => {
  const command = startCommand({ id: "0".repeat(24), action: "clone", repo: "a/b", path: "/a", branch: "", remote: "https://x/v1/access/git/T/a/b.git" })
  assert.ok(command.indexOf("https://x/") > 512)
})
