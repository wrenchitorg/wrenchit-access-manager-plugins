#!/usr/bin/env node
// WAM plugin for Claude Code: a zero-dependency MCP stdio server.
//
// Sign-in is the same OIDC PKCE flow WrenchitCode uses (client wrenchitcode-cli,
// audience wrenchitcode-api, loopback callback on port 14555). Tool calls go to
// the Wrenchit router at ai.wrenchit.net/v1/access/*, which holds the WAM
// service token and forwards on the signed-in account's behalf. Credentials
// never reach this process: WAM applies them upstream and returns scrubbed
// output.
//
// Direct mode (for operators on the WAM host or over a tunnel): set WAM_URL and
// WAM_INTERNAL_TOKEN and the tools call WAM itself, which also unlocks
// wam_http (brokered HTTP calls are not exposed through the router yet).

import { createServer } from "node:http"
import { createHash, randomBytes, randomUUID } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync, unlinkSync, renameSync, existsSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { spawn } from "node:child_process"
import { download, upload, format as formatTransfer } from "./transfer.mjs"
import { check as checkGit, JOB, jobId, readStatus, runLocal, scrub, startCommand, statusCommand } from "./git.mjs"

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const ISSUER = (process.env.WRENCHIT_IDENTITY_URL ?? "https://auth.wrenchit.net").replace(/\/$/, "")
const CLIENT_ID = "wrenchitcode-cli"
const AUDIENCE = "wrenchitcode-api"
const CALLBACK_PORT = Number(process.env.WRENCHIT_CALLBACK_PORT ?? 14555)
const CALLBACK_PATH = "/auth/callback"
const CALLBACK_URL = `http://localhost:${CALLBACK_PORT}${CALLBACK_PATH}`
const ROUTER_BASE = (process.env.WRENCHIT_ROUTER_URL ?? "https://ai.wrenchit.net/v1").replace(/\/v1\/?$/, "").replace(/\/$/, "")
const AUTH_FILE =
  process.env.WAM_PLUGIN_AUTH_FILE ?? join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "wrenchit", "wam-claude", "auth.json")
const REFRESH_SKEW_MS = 90_000
const DIRECT_URL = process.env.WAM_URL?.replace(/\/$/, "")
const DIRECT_TOKEN = process.env.WAM_INTERNAL_TOKEN
const DIRECT_ACTOR = process.env.WAM_ACTOR
const DIRECT = Boolean(DIRECT_URL && DIRECT_TOKEN)
const AGENT = "claude-code"

const log = (...parts) => process.stderr.write(`[wam] ${parts.join(" ")}\n`)

// ---------------------------------------------------------------------------
// Token store (file, 0600, atomic replace)
// ---------------------------------------------------------------------------

function readTokens() {
  try {
    return JSON.parse(readFileSync(AUTH_FILE, "utf8"))
  } catch {
    return undefined
  }
}

function writeTokens(tokens) {
  mkdirSync(dirname(AUTH_FILE), { recursive: true, mode: 0o700 })
  const tmp = `${AUTH_FILE}.${process.pid}.tmp`
  writeFileSync(tmp, JSON.stringify(tokens, null, 2), { mode: 0o600 })
  renameSync(tmp, AUTH_FILE)
}

function clearTokens() {
  try {
    unlinkSync(AUTH_FILE)
  } catch {}
}

function parseClaims(jwt) {
  const parts = jwt?.split(".") ?? []
  if (parts.length !== 3) return {}
  try {
    return JSON.parse(Buffer.from(parts[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"))
  } catch {
    return {}
  }
}

function toTokens(body, current) {
  const claims = parseClaims(body.access_token)
  return {
    access: body.access_token,
    refresh: body.refresh_token ?? current?.refresh ?? "",
    expires: Date.now() + (body.expires_in ?? 900) * 1000,
    email: claims.email ?? current?.email,
    sub: claims.sub ?? current?.sub,
  }
}

// ---------------------------------------------------------------------------
// OIDC: token endpoint, refresh, PKCE sign-in with loopback callback
// ---------------------------------------------------------------------------

async function tokenPost(form) {
  const response = await fetch(`${ISSUER}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", "X-Requested-With": "XMLHttpRequest" },
    body: new URLSearchParams({ client_id: CLIENT_ID, ...form }).toString(),
  })
  const payload = await response.json().catch(() => null)
  return { status: response.status, payload }
}

class SignInRequired extends Error {}

let refreshing
async function accessToken() {
  const current = readTokens()
  if (!current?.refresh) throw new SignInRequired("Not signed in to Wrenchit. Call wam_login first.")
  if (current.access && current.expires - Date.now() > REFRESH_SKEW_MS) return current.access
  refreshing ??= (async () => {
    const { status, payload } = await tokenPost({ grant_type: "refresh_token", refresh_token: current.refresh })
    if (!payload?.access_token) {
      const reason = payload?.error_description ?? payload?.error ?? `HTTP ${status}`
      if (status === 400 || status === 401) {
        clearTokens()
        throw new SignInRequired(`Wrenchit session expired or was revoked (${reason}). Call wam_login again.`)
      }
      throw new Error(`Could not refresh the Wrenchit session: ${reason}`)
    }
    const next = toTokens(payload, current)
    writeTokens(next) // persist before use: the old refresh token is now spent
    return next.access
  })().finally(() => {
    refreshing = undefined
  })
  return refreshing
}

const b64url = (buf) => Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")

function pkce() {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
  const verifier = Array.from(randomBytes(43), (b) => chars[b % chars.length]).join("")
  const challenge = b64url(createHash("sha256").update(verifier).digest())
  return { verifier, challenge }
}

function authorizeUrl({ challenge, state }) {
  const params = new URLSearchParams({
    response_type: "code",
    client_id: CLIENT_ID,
    redirect_uri: CALLBACK_URL,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
    audience: AUDIENCE,
    scope: "openid profile email",
  })
  return `${ISSUER}/oauth2/authorize?${params}`
}

function openBrowser(url) {
  const [cmd, args] =
    process.platform === "darwin" ? ["open", [url]] : process.platform === "win32" ? ["cmd", ["/c", "start", "", url]] : ["xdg-open", [url]]
  try {
    spawn(cmd, args, { stdio: "ignore", detached: true }).on("error", () => {}).unref()
  } catch {}
}

const page = (title, body) =>
  `<!doctype html><meta charset="utf-8"><title>${title}</title><body style="font-family:system-ui;margin:3rem;max-width:36rem"><h2>${title}</h2><p>${body}</p></body>`

// One pending attempt at a time. A sign-in can finish two ways: the browser
// comes back to the loopback listener (same machine), or the user pastes the
// address their browser ended on (any other machine, e.g. this one is a server
// reached over SSH). The pasted code is useless without the PKCE verifier held
// here, so it is not a credential on its own.
let pending
const HEADLESS = Boolean(process.env.SSH_CONNECTION || process.env.SSH_TTY) || (process.platform === "linux" && !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY)

async function redeem(attempt, code) {
  if (attempt.redeeming) return attempt.redeeming
  attempt.redeeming = (async () => {
    try {
      const { status, payload } = await tokenPost({ grant_type: "authorization_code", code, code_verifier: attempt.verifier, redirect_uri: CALLBACK_URL })
      if (!payload?.access_token) throw new Error(payload?.error_description ?? payload?.error ?? `HTTP ${status}`)
      attempt.result = toTokens(payload)
      writeTokens(attempt.result)
    } catch (cause) {
      attempt.error = String(cause.message ?? cause)
    }
    attempt.done = true
    attempt.close()
  })()
  return attempt.redeeming
}

function startSignIn() {
  if (pending && !pending.done) return pending
  const codes = pkce()
  const state = b64url(randomBytes(32))
  const attempt = { url: authorizeUrl({ challenge: codes.challenge, state }), verifier: codes.verifier, state, done: false, error: undefined, result: undefined, listening: true }
  attempt.promise = new Promise((resolve) => {
    const server = createServer(async (req, res) => {
      const url = new URL(req.url ?? "/", CALLBACK_URL)
      if (url.pathname !== CALLBACK_PATH) return res.writeHead(404).end()
      if (url.searchParams.get("state") !== state) {
        res.writeHead(400, { "content-type": "text/html" }).end(page("Wrenchit sign-in", "Unknown or expired sign-in attempt."))
        return
      }
      const code = url.searchParams.get("code")
      const failure = url.searchParams.get("error_description") ?? url.searchParams.get("error")
      if (!code || failure) {
        attempt.done = true
        attempt.error = failure ?? "missing authorization code"
        res.writeHead(200, { "content-type": "text/html" }).end(page("Wrenchit sign-in failed", attempt.error))
        return attempt.close()
      }
      await redeem(attempt, code)
      res.writeHead(200, { "content-type": "text/html" }).end(
        attempt.result
          ? page("Signed in to Wrenchit", `Claude Code can now use Wrenchit Access Manager as ${attempt.result.email ?? attempt.result.sub}. You can close this tab.`)
          : page("Wrenchit sign-in failed", attempt.error),
      )
    })
    attempt.close = () => {
      server.close()
      resolve()
    }
    // A busy port only rules out the automatic way back; pasting still works.
    server.once("error", (cause) => {
      attempt.listening = false
      attempt.listenError = cause.code === "EADDRINUSE" ? `port ${CALLBACK_PORT} is in use` : String(cause.message ?? cause)
    })
    server.listen(CALLBACK_PORT, "localhost")
    setTimeout(() => {
      if (attempt.done) return
      attempt.done = true
      attempt.error = "Sign-in timed out after 10 minutes."
      attempt.close()
    }, 10 * 60 * 1000).unref()
  })
  pending = attempt
  return attempt
}

// Takes what the user pasted: the whole address the browser ended on, or just
// the code from it.
async function finishWithPaste(pasted) {
  const attempt = pending
  if (!attempt || (attempt.done && !attempt.result)) throw new Error("There is no sign-in waiting for a code (it may have timed out). Call wam_login again for a fresh link.")
  if (attempt.done) return attempt
  const value = String(pasted).trim()
  const query = /[?&]code=/.test(value) ? new URL(value.includes("://") ? value : `http://localhost/?${value.replace(/^[?&]/, "")}`).searchParams : undefined
  if (query?.get("error")) throw new Error(`The sign-in page reported: ${query.get("error_description") ?? query.get("error")}`)
  if (query?.get("state") && query.get("state") !== attempt.state) throw new Error("That address belongs to a different sign-in attempt. Open the newest link and paste the address it ends on.")
  const code = query ? query.get("code") : value
  if (!code || /\s/.test(code)) throw new Error("Paste the whole address the browser ended on (it starts with http://localhost:14555/auth/callback?code=...).")
  await redeem(attempt, code)
  return attempt
}

const pasteSteps = (url) =>
  `1. Open this link in a browser on any device and sign in:\n${url}\n2. The browser then tries to open an address starting with http://localhost:${CALLBACK_PORT}${CALLBACK_PATH}?code=... and may show "can't connect". That is expected.\n3. Copy that whole address from the address bar and give it to wam_login as \`code\`. It works once, for 10 minutes, and only for this sign-in.`

// ---------------------------------------------------------------------------
// WAM / router calls
// ---------------------------------------------------------------------------

async function authHeaders() {
  if (DIRECT) {
    return { Authorization: `Bearer ${DIRECT_TOKEN}`, ...(DIRECT_ACTOR ? { "X-WAM-Actor": DIRECT_ACTOR } : {}) }
  }
  return { Authorization: `Bearer ${await accessToken()}` }
}

async function call(method, routerPath, directPath, body, query) {
  const base = DIRECT ? DIRECT_URL : ROUTER_BASE
  const path = DIRECT ? directPath : routerPath
  if (!path) throw new Error("This operation is not available through the Wrenchit router. Set WAM_URL and WAM_INTERNAL_TOKEN for direct access.")
  const url = new URL(base + path)
  for (const [key, value] of Object.entries(query ?? {})) if (value != null && value !== "") url.searchParams.set(key, String(value))
  const response = await fetch(url, {
    method,
    headers: { ...(await authHeaders()), ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  const text = await response.text()
  let json
  try {
    json = JSON.parse(text)
  } catch {}
  return { status: response.status, json, text }
}

function describeFailure(result) {
  const message = result.json?.message ?? result.json?.error?.message ?? result.json?.error ?? result.text.slice(0, 400)
  return `WAM refused the request (HTTP ${result.status}): ${typeof message === "string" ? message : JSON.stringify(message)}`
}

const runId = randomUUID() // one per server process; lets WAM reuse an SSH connection across commands
let step = 0
const actor = () => ({ agent: AGENT, runId, stepId: `claude-${++step}` })

async function listRefs(filter = {}) {
  const result = await call("POST", "/v1/access/refs", "/v1/refs", filter)
  if (result.status !== 200) throw new Error(describeFailure(result))
  return result.json?.refs ?? []
}

const displayName = (ref) => {
  const name = ref.metadata?.name
  return typeof name === "string" && name.trim() ? name.trim() : ref.name.replace(/^SSH_/, "")
}

// A server/secret may be given as a wsm:// reference, its ID (secret name) or
// its display name. Names can change, so a name resolves only when unique.
async function resolveRef(wanted, kind) {
  const target = String(wanted ?? "").trim()
  if (!target) throw new Error(`A ${kind} reference, ID or name is required.`)
  const refs = (await listRefs()).filter((ref) => !kind || ref.kinds?.includes(kind))
  const lower = target.toLowerCase()
  const exact = refs.find((ref) => ref.name.toLowerCase() === lower || ref.reference.split("?")[0].toLowerCase() === lower.split("?")[0])
  if (exact) return exact
  const named = refs.filter((ref) => displayName(ref).toLowerCase() === lower)
  if (named.length === 1) return named[0]
  if (named.length > 1) throw new Error(`Several ${kind} entries are named "${target}". Use the ID instead: ${named.map((r) => r.name).join(", ")}.`)
  throw new Error(`"${target}" is not a permitted ${kind} target. Call wam_refs to see what policy allows.`)
}

function formatRefs(refs) {
  if (refs.length === 0) return "Policy permits nothing for this account yet. Add servers or secrets in WrenchitCode (Settings > Access) or ask an operator for a binding."
  const groups = { ssh: [], cloudflare: [], github: [], http: [] }
  // A lent entry says who lent it and until when; the owner can take it back at any time.
  const lent = (ref) => (ref.shared ? ` — lent by ${ref.sharedByEmail ?? ref.sharedBy ?? "another account"}${ref.expiresAt ? ` until ${ref.expiresAt}` : ""}` : "")
  for (const ref of refs) for (const kind of ref.kinds ?? ["http"]) (groups[kind] ?? (groups[kind] = [])).push(ref)
  const lines = []
  if (groups.ssh.length) {
    lines.push("SSH servers (target by ID; the credential stays inside WAM):")
    for (const ref of groups.ssh) {
      const m = ref.metadata ?? {}
      lines.push(`  ${ref.name} "${displayName(ref)}" — ${m.user ?? "?"}@${m.host ?? "?"}:${m.port ?? 22} — ${ref.environment} — command policy: ${ref.commandPolicy ?? "allowlist"}${lent(ref)}`)
      // Without file paths WAM refuses wam_read, file steps and wam_transfer on that server.
      const trees = (list) => (list ?? []).map((item) => item.replace(/\/\*\*$/, "") || "/").join(", ")
      lines.push(`    files: ${ref.writePaths?.length || ref.readPaths?.length ? [ref.readPaths?.length ? `read ${trees(ref.readPaths)}` : "", ref.writePaths?.length ? `read and write ${trees(ref.writePaths)}` : ""].filter(Boolean).join("; ") : "none (the owner opens folders in WrenchitCode, Settings > Access)"}`)
      lines.push(`    reference: ${ref.reference}`)
    }
  }
  if (groups.cloudflare.length) {
    lines.push("", "Cloudflare tokens:")
    for (const ref of groups.cloudflare) {
      const m = ref.metadata ?? {}
      lines.push(`  ${ref.name} "${displayName(ref)}" — ${ref.environment} — account ${m.account_id ?? "?"}${m.zone_id ? `, zone ${m.zone_id}` : ""} — operations: ${(ref.operations ?? []).join(", ") || "none"}${lent(ref)}`)
      lines.push(`    reference: ${ref.reference}`)
    }
  }
  if (groups.github.length) {
    lines.push("", "GitHub tokens:")
    for (const ref of groups.github) {
      lines.push(`  ${ref.name} "${displayName(ref)}" — ${ref.environment} — repos: ${(ref.repos ?? []).join(", ") || "any the token reaches"} — access: ${ref.access ?? "read"}${ref.access === "write" ? ` — push to: ${(ref.allowPush ?? []).join(", ") || "default branches"} — merge pull requests: ${ref.allowMerge ? "yes" : "no"} — write deploy keys: ${ref.allowWriteDeployKeys ? "yes" : "no"}` : ""}${lent(ref)}`)
      lines.push(`    reference: ${ref.reference}`)
    }
  }
  if (groups.http.length) {
    lines.push("", "HTTP secrets (brokered API calls):")
    for (const ref of groups.http) lines.push(`  ${ref.name} — ${ref.environment} — ${ref.reference}${lent(ref)}`)
    if (!DIRECT) lines.push("  (wam_http needs direct WAM access; the router does not expose it yet)")
  }
  return lines.join("\n")
}

function formatSsh(ref, command, r) {
  const head = `${ref.name} (${r.user}@${r.host}) $ ${command}\nexit ${r.exitCode} — ${r.durationMs}ms${r.reused ? " — reused connection" : ""}${r.truncated ? " — output truncated" : ""}`
  const out = []
  if (r.stdout?.trim()) out.push("stdout:\n" + r.stdout.replace(/\n+$/, ""))
  if (r.stderr?.trim()) out.push("stderr:\n" + r.stderr.replace(/\n+$/, ""))
  return [head, ...out].join("\n")
}

// What the read-only tools accept. They are checked here, before anything is
// sent, so a permission rule that allows a read-only tool can never be used to
// change something.
const READ_STEPS = ["list", "stat", "read", "get"]
// Key and secret files are kept out of the tool that can be allowed without a
// prompt; reading one goes through wam_files, where the user is asked.
const KEY_FILE = /(^|\/)\.ssh(\/|$)|(^|\/)id_(rsa|ed25519|ecdsa|dsa)[^/]*$|\.(pem|key|p12|pfx)$|(^|\/)\.env[^/]*$/i
const cloudflareReads = (operation) => /\.(list|get)$/.test(operation) || ["kv.get", "token.verify", "user.get"].includes(operation)

// Managing servers, tokens, shares, folders and grants goes through the
// Wrenchit router only: it looks up emails, stamps the owner and writes the
// secret store, none of which this process may do itself.
async function manage(method, path, body, query) {
  if (DIRECT) throw new Error("This needs a Wrenchit sign-in through the router; it is not available in direct mode (WAM_URL + WAM_INTERNAL_TOKEN).")
  const result = await call(method, path, undefined, body, query)
  if (result.status < 200 || result.status >= 300) throw new Error(describeFailure(result))
  return result.json ?? {}
}

function formatShares(shares, me) {
  if (shares.length === 0) return "No shares."
  return shares
    .map((share) => {
      const mine = !me || share.owner === me
      const limits = [
        share.kind === "ssh" ? `commands: ${share.commandPolicy ?? "owner's policy"}` : "",
        share.kind === "ssh" ? `files: ${share.files ?? "read"}` : "",
        share.allowOperations?.length ? `operations: ${share.allowOperations.join(", ")}` : "",
        share.repos?.length ? `repos: ${share.repos.join(", ")}` : "",
        share.access ? `access: ${share.access}` : "",
        share.expiresAt ? `until ${share.expiresAt}` : "no expiry",
      ].filter(Boolean)
      return `${share.id}  ${share.kind} ${share.secret} — ${mine ? `lent to ${share.email ?? share.account}` : `lent to you by ${share.ownerEmail ?? share.owner}`} — ${limits.join(", ")}`
    })
    .join("\n")
}

const formatItems = (items) => (items ?? []).map((item) => `${item.kind}:${item.secret}${item.repos?.length ? ` (${item.repos.join(", ")})` : ""}`).join(", ") || "nothing"

function formatUpstream(ref, r) {
  let body = r.body
  try {
    body = JSON.stringify(JSON.parse(r.body), null, 2)
  } catch {}
  return text(`${ref.name}: ${r.method} ${r.path} -> upstream HTTP ${r.status} (${r.upstreamMs}ms)${r.truncated ? " — body truncated" : ""}\n${body}`, r.status >= 400)
}

async function runCloudflare(args) {
  const ref = await resolveRef(args.token, "cloudflare")
  const request = { operation: args.operation }
  for (const key of ["params", "body", "method", "path", "query", "timeoutMs"]) if (args[key] !== undefined) request[key] = args[key]
  const result = await call("POST", "/v1/access/use/cloudflare", "/v1/use/cloudflare", { reference: ref.reference, request, actor: actor() })
  if (result.status !== 200) return text(describeFailure(result), true)
  return formatUpstream(ref, result.json)
}

async function runGitHub(args, request) {
  const ref = await resolveRef(args.token, "github")
  const result = await call("POST", "/v1/access/use/github", "/v1/use/github", { reference: ref.reference, request, actor: actor() })
  if (result.status !== 200) return text(describeFailure(result), true)
  return formatUpstream(ref, result.json)
}

// The GitHub token to use for a repo: the one named, or the only one covering it.
async function tokenFor(repo, wanted) {
  if (wanted) return resolveRef(wanted, "github")
  const refs = (await listRefs()).filter((ref) => ref.kinds?.includes("github"))
  if (refs.length === 0) throw new Error("No GitHub token is set up in WAM for this account. The user adds one in WrenchitCode (Settings > Connectors > GitHub) and lists the repo there.")
  const covers = (pattern) => new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i").test(repo)
  const fits = refs.filter((ref) => !ref.repos?.length || ref.repos.some(covers))
  if (fits.length === 1) return fits[0]
  if (fits.length === 0) throw new Error(`No GitHub token in WAM covers ${repo}. The user can add the repo to a token in WrenchitCode (Settings > Connectors > GitHub).`)
  throw new Error(`Several GitHub tokens cover ${repo}. Name one with token: ${fits.map((ref) => ref.name).join(", ")}.`)
}

async function runGit(args) {
  const { action } = args
  const sshCommand = async (server, command) => {
    const result = await call("POST", "/v1/access/use/ssh", "/v1/use/ssh", { reference: server.reference, request: { command }, actor: actor() })
    if (result.status !== 200) throw new Error(scrub(describeFailure(result)))
    return result.json
  }
  const report = (server, id, status) => {
    if (status.state === "unknown") return text(`No git job ${id} on ${server.name}: it already reported its result, or was never started.`, true)
    const head = status.state === "running" ? `Still running on ${server.name}. Check it with action "status", server "${server.name}" and id "${id}"; do other work meanwhile.` : `git ${status.state} on ${server.name}`
    return text([head, status.log].filter(Boolean).join("\n"), status.state === "failed")
  }
  if (action === "status") {
    if (!args.server || !JOB.test(String(args.id ?? ""))) throw new Error("status needs server and the id an earlier call returned.")
    const server = await resolveRef(args.server, "ssh")
    return report(server, args.id, readStatus((await sshCommand(server, statusCommand(args.id))).stdout))
  }

  const repo = String(args.repo ?? "").trim().replace(/^(https:\/\/github\.com\/|git@github\.com:)/i, "").replace(/\/$/, "").replace(/\.git$/, "")
  const job = { action, repo, path: String(args.path ?? ""), branch: args.branch ? String(args.branch) : undefined }
  const problem = checkGit({ ...job, server: args.server })
  if (problem) throw new Error(problem)
  if (args.server && DIRECT) throw new Error("wam_git on a server needs the Wrenchit router: a server cannot reach WAM itself in direct mode.")
  const server = args.server ? await resolveRef(args.server, "ssh") : undefined
  const token = await tokenFor(repo, args.token)
  const ticket = await call("POST", "/v1/access/use/github/git", "/v1/use/github/git", { reference: token.reference, repo, write: action === "push", actor: actor() })
  if (ticket.status !== 200) return text(describeFailure(ticket), true)
  if (!/^\/v1\/(access\/)?git\/[\w./-]+$/.test(ticket.json?.path ?? "")) throw new Error("WAM did not return a git remote.")
  const remote = (DIRECT ? DIRECT_URL : ROUTER_BASE) + ticket.json.path

  if (!server) {
    const result = await runLocal({ ...job, path: resolve(job.path.replace(/^~(?=[\\/]|$)/, homedir())), remote })
    return text(`git ${action} ${result.ok ? "done" : "failed"} on this machine\n${result.log}`, !result.ok)
  }
  const id = jobId()
  const started = await sshCommand(server, startCommand({ id, ...job, remote }))
  if (started.exitCode !== 0) return text(`git could not start on ${server.name}: ${scrub(started.stderr || started.stdout)}`, true)
  // Most jobs end within this wait; a longer one is followed by its ID.
  for (let polls = 0; polls < 20; polls++) {
    await new Promise((done) => setTimeout(done, polls < 5 ? 1000 : 2000))
    const status = readStatus((await sshCommand(server, statusCommand(id))).stdout)
    if (status.state !== "running") return report(server, id, status)
  }
  return report(server, id, { state: "running" })
}

async function runFiles(args, steps) {
  const ref = await resolveRef(args.server, "ssh")
  const request = { steps, ...(args.continueOnError ? { continueOnError: true } : {}), ...(args.timeoutMs ? { timeoutMs: args.timeoutMs } : {}) }
  const result = await call("POST", "/v1/access/use/ssh/files", "/v1/use/ssh/files", { reference: ref.reference, request, actor: actor() })
  if (result.status !== 200) return text(describeFailure(result), true)
  return text(formatFiles(result.json))
}

async function transferJob(body, failed = false) {
  const result = await call("POST", "/v1/access/use/ssh/transfer", "/v1/use/ssh/transfer", { ...body, actor: actor() })
  if (result.status !== 200) return text(describeFailure(result), true)
  return text(formatJob(result.json), failed && result.json.state === "failed")
}

// Entries this account was lent, or that have no binding, are not its to manage.
function owned(ref, what) {
  if (ref.shared) throw new Error(`${ref.name} was lent to this account; only its owner can ${what} it. To give it back, use wam_unshare.`)
  return ref
}


// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

const tools = [
  {
    name: "wam_login",
    annotations: { readOnlyHint: false, destructiveHint: false },
    description:
      "Sign in to Wrenchit (auth.wrenchit.net) so the other wam_* tools can act for the user's account. On a machine with a browser it opens the sign-in page and waits. On a server or over SSH it returns a link instead: the user opens it on any device, signs in, and pastes back the address their browser ended on, which you pass as `code`. Show the user the link and the steps exactly as returned. Call wam_whoami first to see whether a sign-in already exists.",
    inputSchema: {
      type: "object",
      properties: {
        openBrowser: { type: "boolean", description: "Open the sign-in page in the default browser (default true)." },
        waitSeconds: { type: "integer", description: "How long to wait for the browser to come back before returning the URL for a manual attempt (default 120)." },
        code: { type: "string", description: "To finish a sign-in started on another device: the whole address the browser ended on after signing in (http://localhost:14555/auth/callback?code=...), or just its code. Use this on servers and other machines with no browser." },
      },
    },
  },
  { name: "wam_logout", annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true }, description: "Forget the stored Wrenchit sign-in on this machine.", inputSchema: { type: "object", properties: {} } },
  {
    name: "wam_whoami",
    annotations: { readOnlyHint: true },
    description: "Show whether a Wrenchit sign-in exists, which account it is, and how the plugin reaches WAM (router or direct).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "wam_refs",
    annotations: { readOnlyHint: true, openWorldHint: true },
    description:
      "List everything Wrenchit Access Manager policy lets this account use: SSH servers (with host, user and command policy), Cloudflare tokens (with permitted operations) and HTTP secrets. Metadata only, never values. GitHub tokens (with repos and access) are listed too, and anything another account lent this one says who lent it. Read-only. Call this first to discover IDs and references.",
    inputSchema: {
      type: "object",
      properties: {
        project: { type: "string", description: "WSM project id to filter by (optional)." },
        environment: { type: "string", enum: ["development", "prototype", "production"], description: "Environment to filter by (optional)." },
      },
    },
  },
  {
    name: "wam_ssh",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Run one or more non-interactive shell commands on a permitted server through WAM. WAM holds the SSH key or password, connects, runs the command and returns scrubbed stdout/stderr. Target the server by its ID from wam_refs (e.g. SRV_7K2MQ9XA4BPD) or its wsm:// reference. Commands run in order over one connection and stop at the first non-zero exit. No TTY, no file transfer, no port forwarding. The server's command policy (allowlist/review/full) decides what WAM accepts.",
    inputSchema: {
      type: "object",
      properties: {
        server: { type: "string", description: "Server ID, display name (only if unique) or wsm:// reference." },
        command: { type: "string", description: "A single shell command." },
        commands: { type: "array", items: { type: "string" }, description: "Up to 10 commands to run in order instead of `command`." },
        timeoutMs: { type: "integer", description: "Per-command timeout in milliseconds (optional)." },
      },
      required: ["server"],
    },
  },
  {
    name: "wam_files",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Run a batch of steps on a permitted server through WAM that may change it: shell commands and file operations (read, write, edit, patch, list, stat). For looking only (list, stat, read) use wam_read instead, which never changes anything. Steps run in order over one connection and stop at the first failure unless continueOnError is set. Every file step is checked against the server's file grants, so paths outside them are refused; writes are atomic. Step shapes: {op:\"command\", command}, {op:\"list\"|\"stat\", path}, {op:\"read\", path, offset?, limit?, encoding?}, {op:\"write\", path, content, encoding?}, {op:\"edit\", path, oldText, newText, replaceAll?}, {op:\"patch\", path, diff} where diff is a unified diff for that one file. Edit needs oldText to match exactly once unless replaceAll is set. Use encoding \"base64\" for binary files.",
    inputSchema: {
      type: "object",
      properties: {
        server: { type: "string", description: "Server ID, display name (only if unique) or wsm:// reference." },
        steps: { type: "array", items: { type: "object" }, description: "Ordered steps. Up to the grant's step limit (50 by default)." },
        continueOnError: { type: "boolean", description: "Keep running after a failed step instead of stopping." },
        timeoutMs: { type: "integer", description: "Default per-command timeout in milliseconds (optional)." },
      },
      required: ["server", "steps"],
    },
  },
  {
    name: "wam_transfer",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Copy or move a file or a folder of any size between this machine and a permitted server, or between two servers (or two paths on one), through WAM. from and to are each {server, path}; leave server out for a path on this machine. to.path is the exact path the copy ends up at, never a folder to copy into. Between servers WAM streams the data itself as a job and nothing passes through this machine: a job still running returns an ID for action \"status\" or \"cancel\". A download or upload travels in pieces; if it reports \"partial\", run the same call again and it continues, sending nothing twice. A transfer that finds library or build folders (node_modules, .venv, vendor, target, .git and the like) copies nothing and lists them: run it again with exclude listing them and reinstall on the destination, or set includeLibraries to copy them as they are. Symbolic links and private keys are left out and reported. Every path is checked against the server's file grants. Use this instead of scp, or cat and base64 through commands.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["copy", "move", "plan", "status", "cancel"], description: "copy (default), move (remove the source once everything is copied), cancel for a server-to-server job. plan and status also work here, but wam_transfer_status does both without being able to change anything." },
        from: { type: "object", properties: { server: { type: "string" }, path: { type: "string" } }, required: ["path"], description: "What to copy. server is an ID, unique display name or wsm:// reference; leave it out for this machine." },
        to: { type: "object", properties: { server: { type: "string" }, path: { type: "string" } }, required: ["path"], description: "The exact path the copy ends up at. Leave server out for this machine." },
        exclude: { type: "array", items: { type: "string" }, description: "Names, paths relative to the source, or * patterns to leave out, e.g. [\"node_modules\", \"*.log\"]." },
        includeLibraries: { type: "boolean", description: "Copy library and build folders as they are instead of stopping to ask." },
        overwrite: { type: "boolean", description: "Replace files at the destination that differ. Without it they are reported." },
        id: { type: "string", description: "For status and cancel: the ID a server-to-server transfer returned." },
      },
    },
  },
  {
    name: "wam_cloudflare",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Call the Cloudflare API with a permitted token through WAM. Pick the token by ID or wsm:// reference from wam_refs and name a curated operation: zones.list, zones.get, dns.list, dns.get, dns.create, dns.update, dns.delete, pages.list, pages.get, pages.delete, pages.deployments.list, pages.deployment.create, workers.list, workers.get, workers.delete, workers.domains.list, workers.routes.list, workers.routes.create, workers.routes.delete, kv.namespaces.list, kv.namespaces.create, kv.namespaces.delete, kv.keys.list, kv.get, kv.put, kv.delete, r2.buckets.list, r2.buckets.get, r2.buckets.create, r2.buckets.delete, cache.purge, token.verify, user.get, or the generic `request` with method+path under /client/v4. account_id and zone_id come from the token's metadata unless given in params. The token's permitted operations are listed by wam_refs.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string", description: "Cloudflare token ID, display name (only if unique) or wsm:// reference." },
        operation: { type: "string", description: "Curated operation name, or `request` for a raw call." },
        params: { type: "object", additionalProperties: { type: "string" }, description: "Path parameters such as zone_id, record_id, project_name, namespace_id, key, bucket_name." },
        body: { description: "JSON body for create/update operations (object), or a raw string for kv.put." },
        method: { type: "string", description: "For operation=request: HTTP method." },
        path: { type: "string", description: "For operation=request: path under /client/v4, e.g. /zones." },
        query: { type: "object", additionalProperties: { type: "string" }, description: "Query string parameters (optional)." },
        timeoutMs: { type: "integer" },
      },
      required: ["token", "operation"],
    },
  },
  {
    name: "wam_read",
    annotations: { readOnlyHint: true, openWorldHint: true },
    description:
      "Look at files on a permitted server through WAM without changing anything: list a folder, stat a path, read a file. Key and secret files (.ssh, *.pem, *.key, .env) are not opened here. Read-only by construction: any other step is refused before it is sent, and no shell command can run here. Step shapes: {op:\"list\"|\"stat\", path}, {op:\"read\", path, offset?, limit?, encoding?}, {op:\"get\", path, position?, length?} for a raw piece of a file as base64. Every path is checked against the server's file grants. Prefer this to wam_ssh with ls or cat, and to wam_files, whenever you only need to look.",
    inputSchema: {
      type: "object",
      properties: {
        server: { type: "string", description: "Server ID, display name (only if unique) or wsm:// reference." },
        steps: { type: "array", items: { type: "object" }, description: "Ordered list, stat, read or get steps." },
        continueOnError: { type: "boolean", description: "Keep going after a failed step instead of stopping." },
      },
      required: ["server", "steps"],
    },
  },
  {
    name: "wam_transfer_status",
    annotations: { readOnlyHint: true, openWorldHint: true },
    description:
      "Read-only companion to wam_transfer. With id: how a server-to-server transfer is going. With from {server, path}: a plan of that folder (size, file count, library and build folders such as node_modules) without copying anything. Use the plan before a large copy to decide what to exclude.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "The ID a server-to-server transfer returned." },
        from: { type: "object", properties: { server: { type: "string" }, path: { type: "string" } }, required: ["server", "path"], description: "A folder on a server to plan." },
        exclude: { type: "array", items: { type: "string" }, description: "Names or * patterns the plan should leave out." },
        includeLibraries: { type: "boolean", description: "Count library and build folders instead of listing them as a decision." },
      },
    },
  },
  {
    name: "wam_cloudflare_read",
    annotations: { readOnlyHint: true, openWorldHint: true },
    description:
      "Read from the Cloudflare API with a permitted token through WAM, without changing anything. Accepts only operations that read: any ending in .list or .get (zones.list, zones.get, dns.list, dns.get, pages.list, pages.get, pages.deployments.list, workers.list, workers.get, workers.domains.list, workers.routes.list, kv.namespaces.list, kv.keys.list, kv.get, r2.buckets.list, r2.buckets.get), token.verify, user.get, and `request` with method GET. Anything else is refused before it is sent; use wam_cloudflare for changes.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string", description: "Cloudflare token ID, display name (only if unique) or wsm:// reference." },
        operation: { type: "string", description: "A reading operation, or `request` for a raw GET." },
        params: { type: "object", additionalProperties: { type: "string" }, description: "Path parameters such as zone_id, record_id, project_name, namespace_id, key, bucket_name." },
        path: { type: "string", description: "For operation=request: path under /client/v4." },
        query: { type: "object", additionalProperties: { type: "string" } },
        timeoutMs: { type: "integer" },
      },
      required: ["token", "operation"],
    },
  },
  {
    name: "wam_github_read",
    annotations: { readOnlyHint: true, openWorldHint: true },
    description:
      "Read from the GitHub REST API with a permitted token through WAM: one GET request, e.g. path /repos/OWNER/REPO/pulls. Read-only by construction; use wam_github for anything that changes GitHub. The token's repos and access are listed by wam_refs, and WAM refuses repos outside them.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string", description: "GitHub token ID, display name (only if unique) or wsm:// reference." },
        path: { type: "string", description: "Path under https://api.github.com, e.g. /repos/OWNER/REPO/issues." },
        query: { type: "object", additionalProperties: { type: "string" } },
        timeoutMs: { type: "integer" },
      },
      required: ["token", "path"],
    },
  },
  {
    name: "wam_github",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Change something on GitHub with a permitted token through WAM. operation \"request\" (default) sends one REST call (method, path, optional query and JSON body) and needs a token whose access is write for anything but GET. \"deploy_key.create\" has WAM make a key pair on a permitted server and register its public half as a deploy key on repo (the private key never leaves the server); \"deploy_key.remove\" removes one by keyId. For reads use wam_github_read; to clone, pull or push use wam_git.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string", description: "GitHub token ID, display name (only if unique) or wsm:// reference." },
        operation: { type: "string", enum: ["request", "deploy_key.create", "deploy_key.remove"] },
        method: { type: "string", description: "For request: HTTP method (default GET)." },
        path: { type: "string", description: "For request: path under https://api.github.com." },
        query: { type: "object", additionalProperties: { type: "string" } },
        body: { description: "For request: JSON body (object) or raw string." },
        repo: { type: "string", description: "For deploy keys: OWNER/REPO." },
        title: { type: "string", description: "For deploy_key.create: the key's title on GitHub." },
        readOnly: { type: "boolean", description: "For deploy_key.create: a key that can only pull (default true)." },
        keyId: { type: "integer", description: "For deploy_key.remove: the deploy key's ID." },
        server: { type: "string", description: "For deploy_key.create: the server that gets the key (ID, unique name or wsm:// reference)." },
        timeoutMs: { type: "integer" },
      },
      required: ["token"],
    },
  },
  {
    name: "wam_git",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Clone, pull or push a GitHub repository with git through WAM, on a permitted server or on this machine (leave server out). Works for private repos without any GitHub credential on that machine; none is shown or left behind, and origin stays the normal github.com address. \"clone\" puts repo into path, which must not exist yet (or be empty); \"pull\" fast-forwards the branch checked out at path and never merges or discards work; \"push\" sends the commit checked out at path to branch, which must be one the token may push to (wam_refs lists them). It never force pushes, pushes tags or deletes branches. A long job on a server returns an id: check it with \"status\" (server and id). Submodules are not fetched and Git LFS files arrive as pointers.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["clone", "pull", "push", "status"] },
        repo: { type: "string", description: "OWNER/REPO. Needed for clone, pull and push." },
        server: { type: "string", description: "Server ID, unique display name or wsm:// reference. Leave out to work on this machine." },
        path: { type: "string", description: "The folder to clone into, or the existing checkout. On a server: absolute, or starting with ~/." },
        branch: { type: "string", description: "clone: the branch to check out (default the repo's own). push: the branch on GitHub to push to (required)." },
        token: { type: "string", description: "GitHub token ID, unique display name or wsm:// reference. Only needed when several cover the repo." },
        id: { type: "string", description: "status: the job ID an earlier call returned." },
      },
      required: ["action"],
    },
  },
  {
    name: "wam_shares",
    annotations: { readOnlyHint: true, openWorldHint: true },
    description:
      "List shares. With name (and kind): who one of this account's servers or tokens is lent to. Without: every share this account lent or was lent. Each line starts with the share ID that wam_unshare takes. Read-only.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["ssh", "cloudflare", "github", "http"], description: "Kind of the item named (default ssh)." },
        name: { type: "string", description: "Server or token ID, unique display name or wsm:// reference (optional)." },
      },
    },
  },
  {
    name: "wam_share",
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    description:
      "Lend one of this account's servers or tokens to another Wrenchit account, named by the email they sign in with. They use it through WAM and never see the credential. What they get can only be narrower than the owner's own: for a server commandPolicy is required (allowlist, review or full, never above the owner's), allowCommands for an allowlist, and files (none, read or write; default read); for Cloudflare allowOperations; for GitHub repos and access (read unless write); for an HTTP secret allowHosts. expires is 1d, 7d or 30d; leave it out for no expiry. Sharing again with the same person replaces what the share allows. Only do this when the user asked for it and named the person; the user is asked to confirm every share.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["ssh", "cloudflare", "github", "http"], description: "What is being lent (default ssh)." },
        name: { type: "string", description: "Server or token ID, unique display name or wsm:// reference." },
        email: { type: "string", description: "The email the other person signs in to Wrenchit with." },
        commandPolicy: { type: "string", enum: ["allowlist", "review", "full"] },
        allowCommands: { type: "array", items: { type: "string" }, description: "Command patterns for an allowlist share, e.g. [\"uptime\", \"df -*\"]." },
        files: { type: "string", enum: ["none", "read", "write"] },
        allowOperations: { type: "array", items: { type: "string" } },
        allowHosts: { type: "array", items: { type: "string" } },
        repos: { type: "array", items: { type: "string" } },
        access: { type: "string", enum: ["read", "write"] },
        expires: { type: "string", enum: ["1d", "7d", "30d"] },
      },
      required: ["name", "email"],
    },
  },
  {
    name: "wam_unshare",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
    description: "Revoke a share this account lent, or give back one it was lent, by the share ID from wam_shares. The other account loses access at once.",
    inputSchema: { type: "object", properties: { id: { type: "string", description: "Share ID from wam_shares." } }, required: ["id"] },
  },
  {
    name: "wam_server",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Manage one of this account's own servers. action \"test\" checks that the stored credential still signs in (changes nothing). \"rename\" changes the name people see; the ID, host, credential and command policy stay as they are. \"remove\" deletes the server and its stored credential for good, along with every share of it. This tool cannot add a server, replace a credential, or change the host, user, command policy or allowed commands: those are done by the user in WrenchitCode (Settings > Access).",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["test", "rename", "remove"] },
        server: { type: "string", description: "Server ID, display name (only if unique) or wsm:// reference." },
        newName: { type: "string", description: "For rename: the new display name." },
      },
      required: ["action", "server"],
    },
  },
  {
    name: "wam_token",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Manage one of this account's own Cloudflare or GitHub tokens. action \"test\" checks that the stored token still works (changes nothing). \"remove\" deletes the token from WAM for good, along with every share of it. Adding a token or changing what it may do is done by the user in WrenchitCode (Settings > Access).",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["test", "remove"] },
        kind: { type: "string", enum: ["cloudflare", "github"] },
        token: { type: "string", description: "Token ID, display name (only if unique) or wsm:// reference." },
      },
      required: ["action", "kind", "token"],
    },
  },
  {
    name: "wam_grants",
    annotations: { readOnlyHint: true, openWorldHint: true },
    description:
      "List this account's folders (named groups of servers and tokens) and what each WrenchitCode coil, chat or project has been granted. Read-only.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "wam_grant",
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
    description:
      "Change this account's folders, or what a WrenchitCode coil, chat or project may use. Every save replaces the whole set, so read wam_grants first and send the full list you want. action \"folder_save\" creates a folder (no id) or replaces one (id) with name and items; \"folder_remove\" deletes a folder by id; \"set\" replaces what a scope (coil:<id>, chat:<id> or project:<id>) may use with groups (folder IDs) and items; \"clear\" leaves a scope with nothing. Items are {kind: \"ssh\"|\"cloudflare\"|\"github\"|\"http\", secret: <ID from wam_refs>, repos?}. A grant can only hand on what this account itself may use.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["folder_save", "folder_remove", "set", "clear"] },
        id: { type: "string", description: "Folder ID, for folder_save (replace) and folder_remove." },
        name: { type: "string", description: "Folder name, for folder_save." },
        scope: { type: "string", description: "coil:<id>, chat:<id> or project:<id>, for set and clear." },
        groups: { type: "array", items: { type: "string" }, description: "Folder IDs, for set." },
        items: { type: "array", items: { type: "object" }, description: "Items, for folder_save and set." },
      },
      required: ["action"],
    },
  },
  {
    name: "wam_http",
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    description:
      "Make one HTTP request with a permitted API secret injected by WAM (bearer, basic or header style). The destination host must be allowed by policy for that secret. Returns the upstream status, filtered headers and body with the secret scrubbed. Only available when the plugin has direct WAM access (WAM_URL + WAM_INTERNAL_TOKEN); the Wrenchit router does not expose it yet.",
    inputSchema: {
      type: "object",
      properties: {
        reference: { type: "string", description: "wsm://engine/<project>/<env>/<NAME> reference, or the secret name from wam_refs." },
        style: { type: "string", enum: ["bearer", "basic", "header"], description: "How WAM injects the secret (default bearer)." },
        method: { type: "string", description: "HTTP method (default GET)." },
        url: { type: "string", description: "Full destination URL." },
        headers: { type: "object", additionalProperties: { type: "string" }, description: "Extra request headers. Never set Authorization yourself." },
        body: { type: "string", description: "Raw request body (optional)." },
        timeoutMs: { type: "integer" },
      },
      required: ["reference", "url"],
    },
  },
]

const text = (value, isError = false) => ({ content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }], ...(isError ? { isError: true } : {}) })

// formatJob prints what WAM reports for a plan or a server-to-server transfer.
function formatJob(job) {
  return [
    `${job.state}${job.id ? ` (${job.id})` : ""}${job.message ? `: ${job.message}` : ""}`,
    `${job.filesDone}/${job.files} file(s), ${job.bytesDone}/${job.bytes} bytes${job.unchanged ? `, ${job.unchanged} already there` : ""}${job.removed ? `, ${job.removed} removed from the source` : ""}${job.excluded ? `, ${job.excluded} excluded` : ""}`,
    ...(job.state === "running" ? [`Still running${job.current ? ` (at ${job.current})` : ""}. Check it with action "status" and id "${job.id}"; do other work meanwhile rather than asking in a loop.`] : []),
    ...(job.libraries ?? []).map((item) => `library folder ${item.path}: ${item.hint}`),
    ...(job.skipped ?? []).map((item) => `left out ${item}`),
    ...(job.errors ?? []).map((item) => `error ${item}`),
  ].join("\n")
}

// formatFiles prints one block per step. File content comes back as it is read,
// so the agent can edit from what it saw; hashes show what a write changed.
function formatFiles(response) {
  const header = `${response.steps.length} step(s) ran on ${response.host}${response.stopped ? "; the batch stopped at the first failure" : ""}.`
  const blocks = [header]
  for (const step of response.steps) {
    const target = step.path ? ` ${step.path}` : ""
    const lines = [`[${step.index}] ${step.op}${target}: ${step.ok ? "ok" : `failed: ${step.error}`}`]
    if (step.op === "command") {
      if (step.stdout) lines.push(step.stdout.trimEnd())
      if (step.stderr) lines.push(`stderr:\n${step.stderr.trimEnd()}`)
    }
    if (step.content) lines.push(step.content.replace(/\n$/, ""))
    for (const entry of step.entries ?? []) lines.push(`  ${entry.isDir ? "d" : "-"} ${entry.size}\t${entry.name}`)
    if (step.stat) lines.push(`  ${step.stat.isDir ? "dir" : "file"}, ${step.stat.size} bytes, mode ${step.stat.mode}`)
    if (step.hashAfter) lines.push(`  sha256 ${step.hashBefore || "(new file)"} -> ${step.hashAfter}`)
    if (step.truncated) lines.push("  (output truncated)")
    blocks.push(lines.join("\n"))
  }
  return blocks.join("\n\n")
}

async function handleTool(name, args = {}) {
  switch (name) {
    case "wam_whoami": {
      const mode = DIRECT ? `direct WAM at ${DIRECT_URL}${DIRECT_ACTOR ? ` as actor ${DIRECT_ACTOR}` : " (internal operator)"}` : `Wrenchit router at ${ROUTER_BASE}`
      const tokens = readTokens()
      if (DIRECT) return text(`Mode: ${mode}. Sign-in is not needed in direct mode.`)
      if (!tokens?.refresh) return text(`Mode: ${mode}.\nNot signed in. Call wam_login to sign in with a Wrenchit account.`)
      return text(`Mode: ${mode}.\nSigned in as ${tokens.email ?? "unknown email"} (sub ${tokens.sub ?? "?"}). Access token ${tokens.expires > Date.now() ? `valid for ${Math.round((tokens.expires - Date.now()) / 1000)}s` : "expired; it refreshes on the next call"}.\nCredential file: ${AUTH_FILE}`)
    }
    case "wam_logout": {
      clearTokens()
      return text("Signed out. The stored Wrenchit session on this machine was removed.")
    }
    case "wam_login": {
      if (DIRECT) return text("Direct mode is configured (WAM_URL + WAM_INTERNAL_TOKEN); no sign-in is needed.")
      const existing = readTokens()
      if (existing?.refresh) {
        try {
          await accessToken()
          return text(`Already signed in as ${existing.email ?? existing.sub}. Call wam_logout first to switch accounts.`)
        } catch {}
      }
      if (args.code) {
        const finished = await finishWithPaste(args.code)
        if (finished.result) return text(`Signed in as ${finished.result.email ?? finished.result.sub}. The wam_* tools now act for this account.`)
        pending = undefined
        return text(`Sign-in failed: ${finished.error}. Call wam_login again for a fresh link.`, true)
      }
      const attempt = startSignIn()
      const here = args.openBrowser !== false && !HEADLESS
      if (here) openBrowser(attempt.url)
      log("sign-in URL:", attempt.url)
      // With no browser on this machine there is nothing to wait for.
      const wait = here ? Math.max(5, Math.min(Number(args.waitSeconds ?? 120), 600)) * 1000 : 500
      await Promise.race([attempt.promise, new Promise((r) => setTimeout(r, wait).unref())])
      if (attempt.done && attempt.result) return text(`Signed in as ${attempt.result.email ?? attempt.result.sub}. The wam_* tools now act for this account.`)
      if (attempt.done && attempt.error) {
        pending = undefined
        return text(`Sign-in failed: ${attempt.error}`, true)
      }
      return text(
        here && attempt.listening
          ? `The browser has not come back yet. Ask the user to finish signing in at:\n${attempt.url}\nThen call wam_login again (it resumes the same attempt) or wam_whoami to check.\n\nIf the browser is on another device:\n${pasteSteps(attempt.url)}`
          : `Sign in from any device${attempt.listenError ? ` (${attempt.listenError} here, so the browser cannot come back by itself)` : ""}:\n${pasteSteps(attempt.url)}`,
      )
    }
    case "wam_refs": {
      const refs = await listRefs({ ...(args.project ? { project: args.project } : {}), ...(args.environment ? { environment: args.environment } : {}) })
      return text(formatRefs(refs))
    }
    case "wam_ssh": {
      const ref = await resolveRef(args.server, "ssh")
      const commands = [...(args.commands ?? []), ...(args.command ? [args.command] : [])].map((c) => String(c).trim()).filter(Boolean)
      if (commands.length === 0) throw new Error("command or commands is required.")
      if (commands.length > 10) throw new Error("At most 10 commands per call.")
      const blocks = []
      for (const [index, command] of commands.entries()) {
        const result = await call("POST", "/v1/access/use/ssh", "/v1/use/ssh", {
          reference: ref.reference,
          request: { command, ...(args.timeoutMs ? { timeoutMs: args.timeoutMs } : {}) },
          actor: actor(),
        })
        if (result.status !== 200) {
          blocks.push(`$ ${command}\n${describeFailure(result)}`)
          if (index < commands.length - 1) blocks.push(`${commands.length - index - 1} later command(s) did not run.`)
          return text(blocks.join("\n\n"), true)
        }
        blocks.push(formatSsh(ref, command, result.json))
        if (result.json.exitCode !== 0) {
          if (index < commands.length - 1) blocks.push(`${commands.length - index - 1} later command(s) did not run because the one above failed.`)
          break
        }
      }
      return text(blocks.join("\n\n"))
    }
    case "wam_files": {
      const steps = Array.isArray(args.steps) ? args.steps : []
      if (steps.length === 0) throw new Error("steps is required: at least one step.")
      return runFiles(args, steps)
    }
    case "wam_read": {
      const steps = Array.isArray(args.steps) ? args.steps : []
      if (steps.length === 0) throw new Error("steps is required: at least one step.")
      const refused = steps.filter((item) => !READ_STEPS.includes(item?.op))
      if (refused.length > 0) throw new Error(`wam_read only takes ${READ_STEPS.join(", ")} steps; nothing was sent. Use wam_files for ${[...new Set(refused.map((item) => String(item?.op)))].join(", ")}.`)
      const keys = steps.filter((item) => KEY_FILE.test(String(item?.path ?? "")))
      if (keys.length > 0) throw new Error(`wam_read does not open key or secret files (${keys.map((item) => item.path).join(", ")}); nothing was sent. If the user asked for this, use wam_files.`)
      return runFiles({ server: args.server, continueOnError: args.continueOnError }, steps)
    }
    case "wam_transfer_status": {
      if (args.id) return transferJob({ action: "status", id: args.id })
      if (!args.from?.server || !args.from?.path) throw new Error("Give id for a transfer's status, or from {server, path} for a plan.")
      const source = await resolveRef(args.from.server, "ssh")
      return transferJob({ action: "plan", from: { reference: source.reference, path: args.from.path }, exclude: args.exclude, includeLibraries: args.includeLibraries })
    }
    case "wam_transfer": {
      const action = args.action ?? "copy"
      if (action === "status" || action === "cancel") {
        if (!args.id) throw new Error(`id is required for action ${action}.`)
        const result = await call("POST", "/v1/access/use/ssh/transfer", "/v1/use/ssh/transfer", { action, id: args.id, actor: actor() })
        if (result.status !== 200) return text(describeFailure(result), true)
        return text(formatJob(result.json), result.json.state === "failed")
      }
      if (!args.from?.path) throw new Error("from, with a path, is required.")
      const source = args.from.server ? await resolveRef(args.from.server, "ssh") : undefined
      if (action === "plan") {
        if (!source) throw new Error("plan looks at a folder on a server; name from.server.")
        const result = await call("POST", "/v1/access/use/ssh/transfer", "/v1/use/ssh/transfer", { action, from: { reference: source.reference, path: args.from.path }, exclude: args.exclude, includeLibraries: args.includeLibraries, actor: actor() })
        if (result.status !== 200) return text(describeFailure(result), true)
        return text(formatJob(result.json))
      }
      if (!args.to?.path) throw new Error("to, with a path, is required.")
      const target = args.to.server ? await resolveRef(args.to.server, "ssh") : undefined
      if (!source && !target) throw new Error("A transfer needs a server on at least one side; copy between local paths with the shell.")
      const options = { move: action === "move", exclude: args.exclude, includeLibraries: args.includeLibraries, overwrite: args.overwrite }
      if (source && target) {
        const started = await call("POST", "/v1/access/use/ssh/transfer", "/v1/use/ssh/transfer", {
          action: "start",
          from: { reference: source.reference, path: args.from.path },
          to: { reference: target.reference, path: args.to.path },
          ...options,
          actor: actor(),
        })
        if (started.status !== 200) return text(describeFailure(started), true)
        // A short wait covers most transfers; a long one is followed by its ID.
        let job = started.json
        for (let polls = 0; job.state === "running" && polls < 10; polls++) {
          await new Promise((done) => setTimeout(done, 2000))
          const next = await call("POST", "/v1/access/use/ssh/transfer", "/v1/use/ssh/transfer", { action: "status", id: job.id, actor: actor() })
          if (next.status !== 200) return text(describeFailure(next), true)
          job = next.json
        }
        return text(formatJob(job), job.state === "failed")
      }
      const server = source ?? target
      const run = async (steps, continueOnError) => {
        const result = await call("POST", "/v1/access/use/ssh/files", "/v1/use/ssh/files", { reference: server.reference, request: { steps, continueOnError }, actor: actor() })
        if (result.status !== 200) throw new Error(describeFailure(result))
        return result.json.steps
      }
      const report = target ? await upload(run, resolve(args.from.path), args.to.path, options) : await download(run, args.from.path, resolve(args.to.path), options)
      return text(formatTransfer(report), report.state === "failed")
    }
    case "wam_cloudflare":
      return runCloudflare(args)
    case "wam_cloudflare_read": {
      const operation = String(args.operation ?? "")
      if (operation !== "request" && !cloudflareReads(operation)) throw new Error(`wam_cloudflare_read only reads; "${operation}" was not sent. Use wam_cloudflare for it.`)
      return runCloudflare({ token: args.token, operation, params: args.params, path: args.path, query: args.query, timeoutMs: args.timeoutMs, ...(operation === "request" ? { method: "GET" } : {}) })
    }
    case "wam_github_read": {
      if (!args.path) throw new Error("path is required.")
      return runGitHub(args, { operation: "request", method: "GET", path: args.path, ...(args.query ? { query: args.query } : {}), ...(args.timeoutMs ? { timeoutMs: args.timeoutMs } : {}) })
    }
    case "wam_github": {
      const operation = args.operation ?? "request"
      const request = { operation }
      for (const key of ["method", "path", "query", "body", "repo", "title", "readOnly", "keyId", "timeoutMs"]) if (args[key] !== undefined) request[key] = args[key]
      if (operation === "deploy_key.create") {
        if (!args.server) throw new Error("deploy_key.create needs the server that gets the key.")
        request.server = (await resolveRef(args.server, "ssh")).reference
      }
      return runGitHub(args, request)
    }
    case "wam_git":
      return runGit(args)
    case "wam_shares": {
      const item = args.name ? await resolveRef(args.name, args.kind ?? "ssh") : undefined
      const listed = await manage("GET", "/v1/access/shares", undefined, item ? { kind: args.kind ?? "ssh", name: item.name } : {})
      return text(formatShares(listed.shares ?? [], readTokens()?.sub))
    }
    case "wam_share": {
      const kind = args.kind ?? "ssh"
      const item = owned(await resolveRef(args.name, kind), "share")
      // Left out, a server share would carry the owner's own command policy, so it has to be chosen.
      if (kind === "ssh" && !["allowlist", "review", "full"].includes(args.commandPolicy)) throw new Error("Sharing a server needs commandPolicy: allowlist (with allowCommands), review or full. Pick the narrowest that does the job.")
      const body = { kind, name: item.name, email: String(args.email ?? "").trim() }
      for (const key of ["commandPolicy", "allowCommands", "files", "allowOperations", "allowHosts", "repos", "access", "expires"]) if (args[key] !== undefined) body[key] = args[key]
      const saved = await manage("POST", "/v1/access/shares", body)
      return text(`Shared ${item.name} "${displayName(item)}" with ${body.email}.\n${formatShares([saved.share ?? saved].filter((share) => share?.id))}`)
    }
    case "wam_unshare": {
      if (!args.id) throw new Error("id is required: the share ID from wam_shares.")
      await manage("DELETE", `/v1/access/shares/${encodeURIComponent(args.id)}`)
      return text(`Share ${args.id} is revoked.`)
    }
    case "wam_server": {
      const ref = await resolveRef(args.server, "ssh")
      if (args.action === "test") {
        const result = await manage("POST", "/v1/access/servers/test", { name: ref.name, environment: ref.environment })
        return text(result.status === "authorized" ? `${ref.name} "${displayName(ref)}": the stored credential signs in.` : `${ref.name} "${displayName(ref)}": could not sign in${result.detail ? ` (${result.detail})` : ""}.`, result.status !== "authorized")
      }
      owned(ref, args.action)
      if (args.action === "remove") {
        await manage("DELETE", `/v1/access/servers/${encodeURIComponent(ref.name)}`, undefined, { environment: ref.environment })
        return text(`Removed ${ref.name} "${displayName(ref)}" and its stored credential.`)
      }
      if (args.action !== "rename") throw new Error("action must be test, rename or remove.")
      const newName = String(args.newName ?? "").trim()
      if (!newName) throw new Error("newName is required.")
      // The router rebuilds the whole binding from what a save sends, so the
      // server's current host, policy and allowed commands are read back and
      // sent unchanged. If any of them cannot be read, nothing is saved.
      const listed = await manage("GET", "/v1/access/servers", undefined, { environment: ref.environment })
      const current = (listed.servers ?? []).find((entry) => entry.id === ref.name)
      if (!current || current.shared || current.orphan || !current.host || !current.commandPolicy) throw new Error(`${ref.name} cannot be renamed from here; rename it in WrenchitCode (Settings > Access).`)
      if (current.commandPolicy === "allowlist" && !Array.isArray(current.allowCommands)) throw new Error(`${ref.name} has an allowlist this plugin cannot read back, so renaming here could lose it. Rename it in WrenchitCode (Settings > Access).`)
      await manage("POST", "/v1/access/servers", {
        name: ref.name,
        environment: ref.environment,
        metadata: {
          name: newName,
          kind: "ssh",
          host: current.host,
          port: current.port,
          user: current.user,
          auth: current.auth,
          ...(current.commandPolicy === "allowlist" ? { allowCommands: current.allowCommands } : {}),
        },
        allowHosts: [current.host],
        commandPolicy: current.commandPolicy,
        ...(current.commandPolicy === "allowlist" ? { allowCommands: current.allowCommands } : {}),
      })
      return text(`${ref.name} is now named "${newName}". Its ID, host, credential and command policy are unchanged.`)
    }
    case "wam_token": {
      if (args.kind !== "cloudflare" && args.kind !== "github") throw new Error("kind must be cloudflare or github.")
      const ref = await resolveRef(args.token, args.kind)
      if (args.action === "test") {
        const result = await manage("POST", `/v1/access/${args.kind}/test`, { name: ref.name, environment: ref.environment, ...(args.kind === "cloudflare" && ref.metadata?.auth ? { auth: ref.metadata.auth } : {}) })
        return text(result.status === "authorized" ? `${ref.name}: the stored token works.` : `${ref.name}: the token was not accepted${result.detail ? ` (${result.detail})` : ""}.`, result.status !== "authorized")
      }
      if (args.action !== "remove") throw new Error("action must be test or remove.")
      owned(ref, "remove")
      await manage("DELETE", `/v1/access/${args.kind}/${encodeURIComponent(ref.name)}`, undefined, { environment: ref.environment })
      return text(`Removed the ${args.kind} token ${ref.name} from WAM.`)
    }
    case "wam_grants": {
      const [folders, grants] = await Promise.all([manage("GET", "/v1/access/groups"), manage("GET", "/v1/access/grants")])
      return text(
        [
          "Folders:",
          ...((folders.groups ?? []).map((group) => `  ${group.id} "${group.name}": ${formatItems(group.items)}`)),
          ...((folders.groups ?? []).length ? [] : ["  none"]),
          "",
          "Grants:",
          ...((grants.grants ?? []).map((grant) => `  ${grant.scope}: folders ${(grant.groups ?? []).join(", ") || "none"}; items ${formatItems(grant.items)}`)),
          ...((grants.grants ?? []).length ? [] : ["  none"]),
        ].join("\n"),
      )
    }
    case "wam_grant": {
      if (args.action === "folder_save") {
        if (!args.name) throw new Error("name is required for folder_save.")
        const id = args.id ?? `f_${randomBytes(6).toString("hex")}`
        await manage("PUT", "/v1/access/groups", { id, name: args.name, items: args.items ?? [] })
        return text(`Saved folder ${id} "${args.name}" with ${formatItems(args.items)}.`)
      }
      if (args.action === "folder_remove") {
        if (!args.id) throw new Error("id is required for folder_remove.")
        await manage("DELETE", `/v1/access/groups/${encodeURIComponent(args.id)}`)
        return text(`Removed folder ${args.id}.`)
      }
      if (!/^(coil|chat|project):[A-Za-z0-9_-]{1,128}$/.test(String(args.scope ?? ""))) throw new Error("scope must be coil:<id>, chat:<id> or project:<id>.")
      if (args.action === "set") {
        await manage("PUT", `/v1/access/grants/${encodeURIComponent(args.scope)}`, { groups: args.groups ?? [], items: args.items ?? [] })
        return text(`${args.scope} may now use folders ${(args.groups ?? []).join(", ") || "none"} and items ${formatItems(args.items)}.`)
      }
      if (args.action !== "clear") throw new Error("action must be folder_save, folder_remove, set or clear.")
      await manage("DELETE", `/v1/access/grants/${encodeURIComponent(args.scope)}`)
      return text(`${args.scope} may now use nothing.`)
    }
    case "wam_http": {
      if (!DIRECT) return text("wam_http needs direct WAM access (WAM_URL + WAM_INTERNAL_TOKEN). The Wrenchit router does not broker arbitrary HTTP calls yet.", true)
      const reference = String(args.reference).startsWith("wsm://") ? args.reference : (await resolveRef(args.reference, "http")).reference
      const result = await call("POST", undefined, "/v1/use/http", {
        reference,
        style: args.style ?? "bearer",
        request: {
          method: args.method ?? "GET",
          url: args.url,
          ...(args.headers ? { headers: args.headers } : {}),
          ...(args.body !== undefined ? { body: args.body } : {}),
          ...(args.timeoutMs ? { timeoutMs: args.timeoutMs } : {}),
        },
        actor: actor(),
      })
      if (result.status !== 200) return text(describeFailure(result), true)
      const r = result.json
      return text(`upstream HTTP ${r.status} (${r.upstreamMs}ms)${r.truncated ? " — body truncated" : ""}\nheaders: ${JSON.stringify(r.headers)}\n\n${r.body}`, r.status >= 400)
    }
    default:
      throw new Error(`Unknown tool ${name}`)
  }
}

// ---------------------------------------------------------------------------
// MCP over stdio (newline-delimited JSON-RPC 2.0)
// ---------------------------------------------------------------------------

const send = (message) => process.stdout.write(JSON.stringify(message) + "\n")

async function handle(message) {
  const { id, method, params } = message
  const reply = (result) => id !== undefined && send({ jsonrpc: "2.0", id, result })
  const fail = (code, msg) => id !== undefined && send({ jsonrpc: "2.0", id, error: { code, message: msg } })
  switch (method) {
    case "initialize":
      return reply({
        protocolVersion: params?.protocolVersion ?? "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "wam", version: "0.3.0" },
        instructions:
          "Wrenchit Access Manager tools. Start with wam_refs to see the servers and tokens this account may use. To look without changing anything use the read-only tools: wam_read (list, stat and read files on a server), wam_transfer_status, wam_cloudflare_read, wam_github_read, wam_shares, wam_grants. To change something use wam_ssh (commands), wam_files (edits), wam_transfer (copy, move, download or upload files and folders of any size), wam_cloudflare, wam_github, wam_git (clone, pull, push), wam_http. wam_share and wam_unshare lend a server or token to another account by email; wam_server, wam_token and wam_grant manage what the account already has. Credentials are never returned; do not try to print them, and never ask for one to be typed into a tool.",
      })
    case "notifications/initialized":
    case "notifications/cancelled":
      return
    case "ping":
      return reply({})
    case "tools/list":
      return reply({ tools })
    case "tools/call":
      try {
        return reply(await handleTool(params?.name, params?.arguments ?? {}))
      } catch (cause) {
        return reply(text(cause instanceof Error ? cause.message : String(cause), true))
      }
    default:
      return fail(-32601, `Method not found: ${method}`)
  }
}

let buffer = ""
process.stdin.setEncoding("utf8")
process.stdin.on("data", (chunk) => {
  buffer += chunk
  let index
  while ((index = buffer.indexOf("\n")) >= 0) {
    const line = buffer.slice(0, index).trim()
    buffer = buffer.slice(index + 1)
    if (!line) continue
    let message
    try {
      message = JSON.parse(line)
    } catch {
      send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })
      continue
    }
    handle(message).catch((cause) => log("unhandled:", cause?.stack ?? cause))
  }
})
process.stdin.on("end", () => process.exit(0))
