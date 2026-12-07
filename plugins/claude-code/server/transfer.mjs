// Moves files between this machine and a server through WAM's file batches: a
// file of any size travels in pieces (`get` reads a byte range, `put` appends
// one), small files share a batch, and a run that stops early picks up where it
// left off. Server-to-server copies do not come through here; WAM streams those
// itself as a job.
//
// This is the JavaScript form of WrenchitCode's shared/core/src/access-transfer.ts.
// Change that file and regenerate this one (bun build --no-bundle) so the two
// clients keep behaving the same.
import fs from "node:fs/promises";
import path from "node:path";
const PIECE = 4 << 20;
const SMALL = 1 << 20;
const BATCH_BYTES = 8 << 20;
const BATCH_STEPS = 40;
const MAX_FILES = 200000;
const MAX_REPORTED = 20;
const DEFAULT_BUDGET = 5 * 60000;
const FIRST_BATCH = 8;
const QUICK_BATCH = 4000;
const SLOW_BATCH = 9000;
export const LIBRARY_FOLDERS = {
  node_modules: "reinstall on the destination with npm ci (or pnpm/yarn/bun install)",
  bower_components: "reinstall with bower install",
  ".venv": "recreate the virtualenv on the destination and pip install; a venv holds absolute paths",
  venv: "recreate the virtualenv on the destination and pip install; a venv holds absolute paths",
  "site-packages": "reinstall with pip on the destination",
  __pycache__: "Python rebuilds it",
  ".tox": "tox rebuilds it",
  vendor: "reinstall with composer install, bundle install or go mod vendor, unless the project commits it",
  target: "build output (cargo, maven); rebuild on the destination",
  ".gradle": "Gradle rebuilds it",
  Pods: "reinstall with pod install",
  ".next": "build output; rebuild with next build",
  ".nuxt": "build output; rebuild with nuxt build",
  ".cache": "a cache; it is rebuilt",
  ".pnpm-store": "a package cache; pnpm refills it",
  ".terraform": "provider cache; run terraform init on the destination",
  ".git": "repository history; include it only if the destination needs the repository itself"
};
const report = () => ({
  state: "done",
  message: "",
  files: 0,
  bytes: 0,
  filesDone: 0,
  bytesDone: 0,
  unchanged: 0,
  removed: 0,
  excluded: 0,
  libraries: [],
  skipped: [],
  errors: []
});
const note = (list, text) => {
  if (list.length < MAX_REPORTED)
    list.push(text);
};
export function libraryMessage(found) {
  return `Nothing was copied. The source holds ${found.length} library or build folder(s): ${found.map((item) => item.path).join(", ")}. They are large and usually rebuilt on the destination rather than copied. Run the transfer again with exclude listing the ones to leave out (then reinstall there), or with includeLibraries set to copy them as they are.`;
}
function excluded(patterns, rel, name) {
  return (patterns ?? []).map((pattern) => pattern.trim().replace(/^\/+|\/+$/g, "")).filter(Boolean).some((pattern) => pattern === name || pattern === rel || glob(pattern).test(name) || glob(pattern).test(rel));
}
const glob = (pattern) => new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]")}$`);
function sensitive(file) {
  const parts = file.split(path.sep).join("/").split("/");
  const ssh = parts.indexOf(".ssh");
  if (ssh >= 0 && ssh < parts.length - 1 && !["config", "known_hosts"].includes(parts[parts.length - 1]))
    return true;
  return parts.includes(".gnupg") || parts.slice(-2).join("/") === ".aws/credentials";
}
function permissions(mode) {
  return [...mode.slice(-9)].reduce((bits, char) => bits << 1 | (char === "-" ? 0 : 1), 0);
}
const octal = (mode) => (mode & 511).toString(8);
const batches = (items, size) => Array.from({ length: Math.ceil(items.length / size) }, (_, index) => items.slice(index * size, (index + 1) * size));
function groups(items) {
  return items.reduce((out, item) => {
    const last = out[out.length - 1];
    const weight = (group) => group.reduce((sum, entry) => sum + Math.max(entry.size, 1), 0);
    if (last && last.length < BATCH_STEPS && weight(last) + item.size <= BATCH_BYTES)
      last.push(item);
    else
      out.push([item]);
    return out;
  }, []);
}
function paced(run) {
  let size = FIRST_BATCH;
  return async (steps, continueOnError) => {
    const results = [];
    while (results.length < steps.length) {
      const batch = steps.slice(results.length, results.length + size);
      const started = Date.now();
      const answer = await run(batch, continueOnError).catch((cause) => {
        if (size <= 1)
          throw cause;
        return;
      });
      if (!answer) {
        size = Math.max(1, size >> 1);
        continue;
      }
      results.push(...answer);
      if (answer.length < batch.length)
        break;
      const took = Date.now() - started;
      if (took < QUICK_BATCH)
        size = Math.min(BATCH_STEPS, size * 2);
      if (took > SLOW_BATCH)
        size = Math.max(1, size >> 1);
    }
    return results;
  };
}
const stopped = (out) => (cause) => ({
  ...out,
  state: "failed",
  message: `The transfer stopped: ${cause instanceof Error ? cause.message : String(cause)} ${out.filesDone} of ${out.files} file(s) were done. Run the same transfer again to continue; what is done is not sent twice.`
});
const finish = (out, verb, target, expired) => {
  if (out.errors.length > 0)
    return {
      ...out,
      state: "failed",
      message: `${out.errors.length} file(s) were not ${verb}. Fix what the errors name and run the same transfer again: files already ${verb} are not sent twice.`
    };
  if (expired)
    return {
      ...out,
      state: "partial",
      message: `${out.filesDone} of ${out.files} file(s) ${verb} so far. Run the same transfer again to continue; what is done is not sent twice.`
    };
  return { ...out, message: `${verb} ${out.files} file(s) to ${target}` };
};
export function download(run, remote, local, options = {}) {
  const out = report();
  return downloading(paced(run), remote, local, options, out).catch(stopped(out));
}
async function downloading(run, remote, local, options, out) {
  const deadline = Date.now() + (options.budgetMs ?? DEFAULT_BUDGET);
  const root = (await run([{ op: "stat", path: remote }], true))[0];
  if (!root?.ok || !root.stat)
    return { ...out, state: "failed", message: `source ${remote}: ${root?.error ?? "not found"}` };
  if (root.stat.mode.startsWith("L"))
    return { ...out, state: "failed", message: `source ${remote} is a symbolic link; name the real path` };
  const dirs = [];
  const items = root.stat.isDir ? [] : [{ rel: "", size: root.stat.size, mode: permissions(root.stat.mode), mtime: root.stat.modTime }];
  let pending = root.stat.isDir ? [""] : [];
  while (pending.length > 0) {
    const listing = pending.splice(0, BATCH_STEPS);
    const results = await run(listing.map((dir) => ({ op: "list", path: path.posix.join(remote, dir) })), true);
    for (const [index, dir] of listing.entries()) {
      const result = results[index];
      if (!result?.ok) {
        note(out.errors, `${dir || remote}: ${result?.error ?? "could not be listed"}`);
        continue;
      }
      for (const entry of result.entries ?? []) {
        const rel = path.posix.join(dir, entry.name);
        if (excluded(options.exclude, rel, entry.name))
          out.excluded++;
        else if (entry.mode.startsWith("L"))
          note(out.skipped, `${rel}: a symbolic link; links are not copied`);
        else if (entry.isDir && LIBRARY_FOLDERS[entry.name] && !options.includeLibraries)
          out.libraries.push({ path: rel, hint: LIBRARY_FOLDERS[entry.name] });
        else if (entry.isDir) {
          dirs.push(rel);
          pending = [...pending, rel];
        } else if (!entry.mode.startsWith("-"))
          note(out.skipped, `${rel}: not a regular file`);
        else
          items.push({ rel, size: entry.size, mode: permissions(entry.mode), mtime: entry.modTime });
      }
    }
    if (items.length > MAX_FILES)
      return { ...out, state: "failed", message: `the source holds more than ${MAX_FILES} files; exclude what is not needed or transfer its folders one at a time` };
  }
  out.files = items.length;
  out.bytes = items.reduce((sum, item) => sum + item.size, 0);
  if (out.errors.length > 0)
    return { ...out, state: "failed", message: "part of the source could not be listed" };
  if (out.libraries.length > 0)
    return { ...out, state: "needs_decision", message: libraryMessage(out.libraries) };
  const existing = await fs.lstat(local).catch(() => {
    return;
  });
  if (existing?.isSymbolicLink())
    return { ...out, state: "failed", message: `${local} is a symbolic link; name the real path` };
  if (existing && existing.isDirectory() !== root.stat.isDir)
    return {
      ...out,
      state: "failed",
      message: root.stat.isDir ? `${local} exists and is not a folder` : `${local} is a folder; the destination is the exact path of the copy, so add the file name`
    };
  if (root.stat.isDir) {
    await fs.mkdir(local, { recursive: true });
    for (const dir of dirs.toSorted())
      await fs.mkdir(path.join(local, dir), { recursive: true });
  }
  const target = (item) => item.rel ? path.join(local, item.rel) : local;
  const source = (item) => item.rel ? path.posix.join(remote, item.rel) : remote;
  const part = (item) => path.join(path.dirname(target(item)), `.${path.basename(target(item))}.wam-part`);
  const land = async (item) => {
    await fs.chmod(part(item), item.mode);
    await fs.utimes(part(item), item.mtime, item.mtime);
    await fs.rename(part(item), target(item));
    out.filesDone++;
  };
  const wanted = [];
  const done = [];
  for (const item of items) {
    const info = await fs.lstat(target(item)).catch(() => {
      return;
    });
    if (info?.isFile() && info.size === item.size && Math.floor(info.mtimeMs / 1000) === item.mtime) {
      out.unchanged++;
      out.filesDone++;
      out.bytesDone += item.size;
      done.push(item);
    } else if (info && !info.isFile())
      note(out.errors, `${item.rel || local}: the destination exists and is not a regular file`);
    else if (info && !options.overwrite)
      note(out.errors, `${item.rel || local}: a different file is already at the destination; set overwrite to replace it`);
    else
      wanted.push(item);
  }
  let expired = false;
  for (const group of groups(wanted.filter((item) => item.size <= SMALL))) {
    if (expired = Date.now() > deadline)
      break;
    const results = await run(group.map((item) => ({ op: "get", path: source(item), length: Math.max(item.size, 1) })), true);
    for (const [index, item] of group.entries()) {
      const result = results[index];
      if (!result?.ok || !result.eof) {
        note(out.errors, `${item.rel || remote}: ${result?.error ?? "the file changed while it was read"}`);
        continue;
      }
      await fs.writeFile(part(item), Buffer.from(result.content ?? "", "base64"));
      await land(item);
      out.bytesDone += item.size;
      done.push(item);
    }
  }
  for (const item of wanted.filter((entry) => entry.size > SMALL)) {
    if (expired || (expired = Date.now() > deadline))
      break;
    let position = (await fs.stat(part(item)).catch(() => {
      return;
    }))?.size ?? 0;
    if (position > item.size)
      position = 0;
    if (position === 0)
      await fs.writeFile(part(item), "");
    out.bytesDone += position;
    let failed = false;
    let complete = false;
    while (!complete && !failed && !(expired = Date.now() > deadline)) {
      const result = (await run([{ op: "get", path: source(item), position, length: PIECE }], true))[0];
      if (!result?.ok) {
        note(out.errors, `${item.rel || remote}: ${result?.error ?? "read failed"}`);
        failed = true;
        continue;
      }
      const data = Buffer.from(result.content ?? "", "base64");
      await fs.appendFile(part(item), data);
      position += data.length;
      out.bytesDone += data.length;
      complete = result.eof === true;
    }
    if (!complete)
      continue;
    await land(item);
    done.push(item);
  }
  if (options.move && !expired && out.errors.length === 0) {
    for (const batch of batches(done, BATCH_STEPS)) {
      const results = await run(batch.map((item) => ({ op: "remove", path: source(item) })), true);
      out.removed += results.filter((result) => result.ok).length;
    }
    if (root.stat.isDir)
      for (const batch of batches([...dirs.toSorted().toReversed(), ""], BATCH_STEPS))
        await run(batch.map((dir) => ({ op: "remove", path: path.posix.join(remote, dir) })), true);
    if (out.removed < done.length)
      return {
        ...out,
        state: "failed",
        message: `Everything was downloaded to ${local}, but ${done.length - out.removed} file(s) could not be removed from the server: a move needs write access to the source path.`
      };
  }
  return finish(out, "downloaded", local, expired);
}
export function upload(run, local, remote, options = {}) {
  const out = report();
  return uploading(paced(run), local, remote, options, out).catch(stopped(out));
}
async function uploading(run, local, remote, options, out) {
  const deadline = Date.now() + (options.budgetMs ?? DEFAULT_BUDGET);
  const root = await fs.lstat(local).catch(() => {
    return;
  });
  if (!root)
    return { ...out, state: "failed", message: `source ${local} does not exist` };
  if (root.isSymbolicLink())
    return { ...out, state: "failed", message: `source ${local} is a symbolic link; name the real path` };
  if (!root.isDirectory() && !root.isFile())
    return { ...out, state: "failed", message: `source ${local} is not a regular file or a folder` };
  if (root.isFile() && sensitive(local))
    return { ...out, state: "failed", message: `${local} is a private key or credential file; it stays on this machine` };
  const dirs = [];
  const items = root.isFile() ? [{ rel: "", size: root.size, mode: root.mode & 511, mtime: Math.floor(root.mtimeMs / 1000) }] : [];
  let pending = root.isDirectory() ? [""] : [];
  while (pending.length > 0) {
    const dir = pending.pop();
    const entries = await fs.readdir(path.join(local, dir), { withFileTypes: true });
    for (const entry of entries.toSorted((a, b) => a.name.localeCompare(b.name))) {
      const rel = path.posix.join(dir.split(path.sep).join("/"), entry.name);
      if (excluded(options.exclude, rel, entry.name))
        out.excluded++;
      else if (entry.isSymbolicLink())
        note(out.skipped, `${rel}: a symbolic link; links are not copied`);
      else if (sensitive(path.join(local, rel)))
        note(out.skipped, `${rel}: a private key or credential file; it stays on this machine`);
      else if (entry.isDirectory() && LIBRARY_FOLDERS[entry.name] && !options.includeLibraries)
        out.libraries.push({ path: rel, hint: LIBRARY_FOLDERS[entry.name] });
      else if (entry.isDirectory()) {
        dirs.push(rel);
        pending = [...pending, rel];
      } else if (!entry.isFile())
        note(out.skipped, `${rel}: not a regular file`);
      else {
        const info = await fs.stat(path.join(local, rel));
        items.push({ rel, size: info.size, mode: info.mode & 511, mtime: Math.floor(info.mtimeMs / 1000) });
      }
    }
    if (items.length > MAX_FILES)
      return { ...out, state: "failed", message: `the source holds more than ${MAX_FILES} files; exclude what is not needed or transfer its folders one at a time` };
  }
  out.files = items.length;
  out.bytes = items.reduce((sum, item) => sum + item.size, 0);
  if (out.libraries.length > 0)
    return { ...out, state: "needs_decision", message: libraryMessage(out.libraries) };
  const source = (item) => item.rel ? path.join(local, item.rel) : local;
  const target = (item) => item.rel ? path.posix.join(remote, item.rel) : remote;
  const there = (await run([{ op: "stat", path: remote }], true))[0];
  if (there?.ok && there.stat && there.stat.isDir !== root.isDirectory())
    return {
      ...out,
      state: "failed",
      message: root.isDirectory() ? `${remote} exists and is not a folder` : `${remote} is a folder; the destination is the exact path of the copy, so add the file name`
    };
  if (root.isDirectory())
    for (const batch of batches(["", ...dirs.toSorted()], BATCH_STEPS)) {
      const results = await run(batch.map((dir) => ({ op: "mkdir", path: path.posix.join(remote, dir) })), false);
      const failed = results.find((result) => !result.ok);
      if (failed)
        return { ...out, state: "failed", message: `destination: ${failed.error}` };
    }
  const wanted = [];
  const done = [];
  for (const batch of batches(items, BATCH_STEPS)) {
    const results = await run(batch.map((item) => ({ op: "stat", path: target(item) })), true);
    for (const [index, item] of batch.entries()) {
      const stat = results[index]?.stat;
      if (stat && !stat.isDir && stat.mode.startsWith("-") && stat.size === item.size && stat.modTime === item.mtime) {
        out.unchanged++;
        out.filesDone++;
        out.bytesDone += item.size;
        done.push(item);
      } else if (stat && !stat.mode.startsWith("-"))
        note(out.errors, `${item.rel || remote}: the destination exists and is not a regular file`);
      else if (stat && !options.overwrite)
        note(out.errors, `${item.rel || remote}: a different file is already at the destination; set overwrite to replace it`);
      else
        wanted.push(item);
    }
  }
  let expired = false;
  for (const group of groups(wanted.filter((item) => item.size <= SMALL))) {
    if (expired = Date.now() > deadline)
      break;
    const steps = await Promise.all(group.map(async (item) => ({
      op: "put",
      path: target(item),
      content: (await fs.readFile(source(item))).toString("base64"),
      encoding: "base64",
      final: true,
      mode: octal(item.mode),
      modTime: item.mtime
    })));
    const results = await run(steps, true);
    for (const [index, item] of group.entries()) {
      const result = results[index];
      if (!result?.ok) {
        note(out.errors, `${item.rel || local}: ${result?.error ?? "upload failed"}`);
        continue;
      }
      out.filesDone++;
      out.bytesDone += item.size;
      done.push(item);
    }
  }
  for (const item of wanted.filter((entry) => entry.size > SMALL)) {
    if (expired || (expired = Date.now() > deadline))
      break;
    const handle = await fs.open(source(item), "r");
    let position = 0;
    let id;
    let failed = false;
    while (position < item.size && !failed) {
      const piece = Buffer.alloc(Math.min(PIECE, item.size - position));
      const read = (await handle.read(piece, 0, piece.length, position)).bytesRead;
      const final = position + read >= item.size;
      const result = (await run([
        {
          op: "put",
          path: target(item),
          content: piece.subarray(0, read).toString("base64"),
          encoding: "base64",
          position,
          ...id ? { upload: id } : {},
          ...final ? { final, mode: octal(item.mode), modTime: item.mtime } : {}
        }
      ], true))[0];
      if (!result?.ok || read === 0) {
        note(out.errors, `${item.rel || local}: ${result?.error ?? "the file changed while it was read"}`);
        failed = true;
        continue;
      }
      id = result.upload;
      position += read;
      out.bytesDone += read;
    }
    await handle.close();
    if (failed && id)
      await run([{ op: "remove", path: path.posix.join(path.posix.dirname(target(item)), `.${path.posix.basename(target(item))}.wam-${id}`) }], true);
    if (failed)
      continue;
    out.filesDone++;
    done.push(item);
  }
  if (options.move && !expired && out.errors.length === 0) {
    for (const item of done)
      await fs.rm(source(item)).then(() => out.removed++, () => {
        return;
      });
    if (root.isDirectory())
      for (const dir of [...dirs.toSorted().toReversed(), ""])
        await fs.rmdir(path.join(local, dir)).catch(() => {
          return;
        });
  }
  return finish(out, "uploaded", remote, expired);
}
export function format(result) {
  const lines = [
    `${result.state}: ${result.message}`,
    `${result.filesDone}/${result.files} file(s), ${result.bytesDone}/${result.bytes} bytes${result.unchanged ? `, ${result.unchanged} already there` : ""}${result.removed ? `, ${result.removed} removed from the source` : ""}${result.excluded ? `, ${result.excluded} excluded` : ""}`,
    ...result.libraries.map((item) => `library folder ${item.path}: ${item.hint}`),
    ...result.skipped.map((item) => `left out ${item}`),
    ...result.errors.map((item) => `error ${item}`)
  ];
  return lines.join(`
`);
}
