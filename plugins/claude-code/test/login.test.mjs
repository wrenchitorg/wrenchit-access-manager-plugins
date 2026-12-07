// Signs in the way a server with no browser does: wam_login returns a link,
// the "browser" ends on a localhost address elsewhere, and that address is
// pasted back. A stand-in sign-in service checks the PKCE verifier.
//   node --test plugins/claude-code/test
import { test, before, after } from "node:test"
import assert from "node:assert/strict"
import { createServer } from "node:http"
import { createHash } from "node:crypto"
import { spawn } from "node:child_process"
import { existsSync, mkdtempSync, readFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, dirname } from "node:path"
import { fileURLToPath } from "node:url"

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const authFile = join(mkdtempSync(join(tmpdir(), "wam-login-")), "auth.json")
const b64url = (buffer) => buffer.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
const jwt = b64url(Buffer.from("{}")) + "." + b64url(Buffer.from(JSON.stringify({ sub: "acct_1", email: "me@example.com" }))) + ".sig"

let issuer
let busy
let child
let exchanges = []
let challenge
const pending = new Map()
let nextId = 1

before(async () => {
  issuer = createServer((req, res) => {
    let raw = ""
    req.on("data", (chunk) => (raw += chunk))
    req.on("end", () => {
      const form = new URLSearchParams(raw)
      exchanges.push(Object.fromEntries(form))
      const proven = b64url(createHash("sha256").update(form.get("code_verifier") ?? "").digest()) === challenge
      const good = form.get("code") === "good-code" && proven
      res.writeHead(good ? 200 : 400, { "content-type": "application/json" }).end(JSON.stringify(good ? { access_token: jwt, refresh_token: "refresh-1", expires_in: 900 } : { error: "invalid_grant", error_description: "code was not accepted" }))
    })
  })
  // Something else holds the callback port, as the desktop app does on a laptop.
  busy = createServer((_, res) => res.end())
  await new Promise((done) => issuer.listen(0, "127.0.0.1", done))
  await new Promise((done) => busy.listen(0, "localhost", done))
  const env = { PATH: process.env.PATH, SSH_CONNECTION: "1.2.3.4 1 5.6.7.8 22", WRENCHIT_IDENTITY_URL: `http://127.0.0.1:${issuer.address().port}`, WRENCHIT_CALLBACK_PORT: String(busy.address().port), WAM_PLUGIN_AUTH_FILE: authFile }
  child = spawn(process.execPath, [join(root, "server/index.mjs")], { env, stdio: ["pipe", "pipe", "ignore"] })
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
  issuer.close()
  busy.close()
})

const login = (args) =>
  new Promise((done) => {
    const id = nextId++
    pending.set(id, (result) => done({ text: result.content[0].text, failed: result.isError === true }))
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "wam_login", arguments: args } }) + "\n")
  })

test("a server with no browser signs in with a link and a pasted address", async () => {
  const started = await login({})
  assert.equal(started.failed, false)
  const link = new URL(started.text.match(/http:\/\/127\.0\.0\.1:\d+\/oauth2\/authorize\S+/)[0])
  challenge = link.searchParams.get("code_challenge")
  const state = link.searchParams.get("state")
  const callback = link.searchParams.get("redirect_uri")
  assert.match(started.text, /Copy that whole address/)

  const stranger = await login({ code: `${callback}?code=good-code&state=someone-elses` })
  assert.equal(stranger.failed, true)
  assert.equal(exchanges.length, 0, "a code for another attempt was sent to the sign-in service")
  assert.equal((await login({ code: "two words" })).failed, true)
  assert.equal(existsSync(authFile), false)

  const done = await login({ code: `${callback}?code=good-code&state=${state}` })
  assert.equal(done.failed, false, done.text)
  assert.match(done.text, /Signed in as me@example\.com/)
  assert.equal(exchanges.length, 1)
  assert.equal(exchanges[0].redirect_uri, callback)
  assert.equal(JSON.parse(readFileSync(authFile, "utf8")).refresh, "refresh-1")
  assert.match((await login({})).text, /Already signed in as me@example\.com/)
})
