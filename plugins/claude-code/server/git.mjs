// Clone, pull and push with git through WAM, on a permitted server or on this
// machine. WAM hands out a short-lived remote for one repository, and that
// remote's address is itself a credential. So it stays in here: git gets it as
// a rewrite of the ordinary github.com address for one command only, the
// checkout keeps github.com as its origin, and every line of output is
// scrubbed before it is returned.

import { randomBytes } from "node:crypto"
import { spawn } from "node:child_process"

export const REPO = /^[A-Za-z0-9][A-Za-z0-9-]*\/(?!\.{1,2}$)[A-Za-z0-9._-]+$/
export const JOB = /^[0-9a-f]{24}$/
const BRANCH = /^(?![-/.])(?!.*(?:\.\.|\/\/|\/\.|@\{|\.lock$|[/.]$))[A-Za-z0-9._/+-]+$/

/** A remote's address with the part that grants access taken out. */
export const scrub = (text) => String(text ?? "").replace(/https?:\/\/[^\s'"]*\/v1\/(?:access\/)?git\/[^\s'"]*/g, "<WAM git remote>")

/** What is wrong with a request, checked before WAM is asked for a remote. */
export function check({ action, repo, path, branch, server }) {
  if (!["clone", "pull", "push"].includes(action)) return "action must be clone, pull, push or status."
  if (!REPO.test(repo)) return "repo must look like OWNER/REPO."
  if (!path) return "path is required: the folder to clone into, or the existing checkout."
  if (/[\0\r\n]/.test(path)) return "path has characters a folder name cannot carry."
  if (server && !/^(\/|~\/)/.test(path)) return "path on a server must be absolute, or start with ~/."
  if (branch && !BRANCH.test(branch)) return "branch is not a valid branch name."
  if (action === "push" && !branch) return "push needs branch: the branch on GitHub to push the current commit to."
  if (action === "pull" && branch) return "pull updates the branch that is checked out; leave branch out."
}

// The work on a server. It runs in the background because WAM ends a command
// after its own timeout, which a large clone outlasts; the job folder says when
// it is done. The scripts are passed whole to sh, with every value as an
// argument, so nothing the caller names is read as shell.
const SETUP = `
job=$1; action=$2; repo=$3; path=$4; branch=$5; remote=$6
export GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1
case "$path" in "~/"*) path="$HOME/\${path#??}" ;; esac
wamgit() { git -c "url.$remote.insteadOf=https://github.com/$repo.git" "$@"; }
work() {
  command -v git >/dev/null || { echo "git is not installed on this server"; return 127; }
  if [ "$action" = clone ]; then
    if [ -n "$branch" ]; then wamgit clone --branch "$branch" -- "https://github.com/$repo.git" "$path" || return
    else wamgit clone -- "https://github.com/$repo.git" "$path" || return; fi
    cd -- "$path" || return
  else
    cd -- "$path" || return
    top=$(git rev-parse --show-toplevel) || return
    cd -- "$top" || return
    origin=$(git config --get remote.origin.url | tr "[:upper:]" "[:lower:]")
    origin=\${origin%/}; origin=\${origin%.git}
    wanted=$(printf %s "$repo" | tr "[:upper:]" "[:lower:]")
    case "$origin" in */"$wanted"|*:"$wanted") ;; *) echo "the checkout at $path does not have $repo as its origin"; return 1 ;; esac
    if [ "$action" = pull ]; then
      current=$(git symbolic-ref --quiet --short HEAD) || { echo "no branch is checked out, so there is nothing to pull into"; return 1; }
      wamgit fetch --no-write-fetch-head --prune "https://github.com/$repo.git" "+refs/heads/*:refs/remotes/origin/*" 2>"$job/fetch" || {
        if grep -q "no-write-fetch-head" "$job/fetch"; then
          wamgit fetch --prune "https://github.com/$repo.git" "+refs/heads/*:refs/remotes/origin/*"; code=$?
          rm -f -- "$(git rev-parse --git-path FETCH_HEAD)"
          [ "$code" = 0 ] || return "$code"
        else cat "$job/fetch"; return 1; fi
      }
      git merge --ff-only "refs/remotes/origin/$current" || return
    else
      wamgit push "https://github.com/$repo.git" "HEAD:refs/heads/$branch" || return
    fi
  fi
  echo "branch: $(git symbolic-ref --quiet --short HEAD || echo none)"
  echo "commit: $(git log -1 --format="%h %s")"
}
work >"$job/log" 2>&1
echo $? >"$job/code"
mv "$job/code" "$job/exit"`.trim()

const quote = (value) => `'${String(value).replace(/'/g, `'\\''`)}'`
const folder = (id) => `/tmp/wam-git-${id}`

/**
 * The command that starts the work on a server. The remote comes last: WAM's
 * audit line keeps the start of a command, and must not record a credential.
 */
export function startCommand({ id, action, repo, path, branch, remote }) {
  const args = [folder(id), action, repo, path, branch ?? "", remote].map(quote).join(" ")
  return `(umask 077; mkdir ${folder(id)}) && { nohup sh -c ${quote(SETUP)} wam-git ${args} </dev/null >/dev/null 2>&1 & }`
}

/** Prints "exit CODE" or "running" (or "unknown"), then the log; a finished job's folder is removed. */
export const statusCommand = (id) =>
  `if [ -f ${folder(id)}/exit ]; then echo "exit $(cat ${folder(id)}/exit)"; tail -c 8000 ${folder(id)}/log; rm -rf ${folder(id)}; elif [ -d ${folder(id)} ]; then echo running; tail -c 2000 ${folder(id)}/log 2>/dev/null; else echo unknown; fi`

export const jobId = () => randomBytes(12).toString("hex")

/** Reads what statusCommand printed. */
export function readStatus(stdout) {
  const [head, ...rest] = String(stdout ?? "").split("\n")
  const exit = /^exit (\d+)$/.exec(head.trim())
  return { state: exit ? (exit[1] === "0" ? "done" : "failed") : head.trim() === "running" ? "running" : "unknown", log: scrub(rest.join("\n").trim()) }
}

/** The same work on this machine. Answers { ok, log }. */
export async function runLocal({ action, repo, path, branch, remote }) {
  const address = `https://github.com/${repo}.git`
  const log = []
  const git = (args, cwd) =>
    new Promise((done) => {
      const child = spawn("git", args, { cwd, stdio: ["ignore", "pipe", "pipe"], windowsHide: true, env: { ...process.env, GIT_TERMINAL_PROMPT: "0", GIT_LFS_SKIP_SMUDGE: "1" } })
      let out = ""
      for (const stream of [child.stdout, child.stderr]) stream.setEncoding("utf8").on("data", (chunk) => (out = (out + chunk).slice(-8000)))
      child.on("error", (cause) => done({ ok: false, out: cause.code === "ENOENT" ? `git is not installed here, or ${cwd ?? "the folder"} does not exist` : cause.message }))
      child.on("close", (code) => done({ ok: code === 0, out: out.trim() }))
    })
  const step = async (args, cwd) => {
    const result = await git(args, cwd)
    if (result.out) log.push(result.out)
    return result.ok
  }
  const rewrite = ["-c", `url.${remote}.insteadOf=${address}`]
  const work = async () => {
    if (action === "clone") return step([...rewrite, "clone", ...(branch ? ["--branch", branch] : []), "--", address, path])
    const origin = (await git(["config", "--get", "remote.origin.url"], path)).out.toLowerCase().replace(/\/$/, "").replace(/\.git$/, "")
    if (!origin.endsWith(`/${repo.toLowerCase()}`) && !origin.endsWith(`:${repo.toLowerCase()}`)) return log.push(`the checkout at ${path} does not have ${repo} as its origin`) && false
    if (action === "push") return step([...rewrite, "push", address, `HEAD:refs/heads/${branch}`], path)
    const current = await git(["symbolic-ref", "--quiet", "--short", "HEAD"], path)
    if (!current.ok) return log.push("no branch is checked out, so there is nothing to pull into") && false
    return (
      (await step([...rewrite, "fetch", "--no-write-fetch-head", "--prune", address, "+refs/heads/*:refs/remotes/origin/*"], path)) &&
      step(["merge", "--ff-only", `refs/remotes/origin/${current.out}`], path)
    )
  }
  const ok = await work()
  if (ok) {
    const head = await git(["symbolic-ref", "--quiet", "--short", "HEAD"], path)
    log.push(`branch: ${head.out || "none"}`, `commit: ${(await git(["log", "-1", "--format=%h %s"], path)).out}`)
  }
  return { ok, log: scrub(log.join("\n")) }
}
