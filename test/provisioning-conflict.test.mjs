// Provisioning must fail closed on an identity mismatch instead of reusing a
// Linux account that belongs to another uid (Fase 5 / 5.2.1).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, chmodSync, mkdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'

// The supervisor shells out to id/getent/groupadd/useradd. The test replaces
// them with scripts that answer from a fixed table, so it exercises the real
// decision logic without touching the host's account database.
const ACCOUNTS = { byName: {}, byUid: {}, groups: {} }

function script(dir, name, body) {
  const path = join(dir, name)
  writeFileSync(path, `#!/bin/sh\n${body}\n`)
  chmodSync(path, 0o755)
  return path
}

function makeBin() {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-provision-bin-'))
  const table = join(dir, 'accounts.json')

  script(dir, 'id', `
ARGV="$*" node -e '
const t = JSON.parse(require("fs").readFileSync(process.env.ACCOUNTS, "utf8"));
const [op, key] = process.env.ARGV.split(" ");
if (op === "-u") { const v = t.byName[key]; if (v === undefined) process.exit(1); process.stdout.write(String(v) + "\\n"); }
else { const v = t.byUid[key]; if (v === undefined) process.exit(1); process.stdout.write(v + "\\n"); }
'`)
  script(dir, 'getent', `
ARGV="$*" node -e '
const t = JSON.parse(require("fs").readFileSync(process.env.ACCOUNTS, "utf8"));
const [db, key] = process.env.ARGV.split(" ");
if (db === "passwd") { const v = t.byUid[key]; if (v === undefined) process.exit(2); process.stdout.write(v + ":x:" + key + ":" + key + "::/home/" + v + ":/bin/bash\\n"); }
else { const v = t.groups[key]; if (v === undefined) process.exit(2); process.stdout.write(key + ":x:" + v + ":\\n"); }
'`)
  script(dir, 'groupadd', `ARGV="$*" node -e '
const fs = require("fs"); const t = JSON.parse(fs.readFileSync(process.env.ACCOUNTS, "utf8"));
const argv = process.env.ARGV.split(" ");
const gid = Number(argv[argv.indexOf("-g") + 1]);
const name = argv[argv.length - 1];
if (t.groups[name] !== undefined) { process.stderr.write("group exists\\n"); process.exit(9); }
t.groups[name] = gid; fs.writeFileSync(process.env.ACCOUNTS, JSON.stringify(t));
'`)
  script(dir, 'useradd', `ARGV="$*" node -e '
const fs = require("fs"); const t = JSON.parse(fs.readFileSync(process.env.ACCOUNTS, "utf8"));
const argv = process.env.ARGV.split(" ");
const name = argv[argv.length - 1];
const uid = argv[argv.indexOf("-u") + 1];
if (t.byUid[uid] !== undefined || t.byName[name] !== undefined) {
  process.stderr.write("useradd: UID " + uid + " is not unique\\n");
  process.exit(4);
}
t.byName[name] = Number(uid); t.byUid[String(uid)] = name;
fs.writeFileSync(process.env.ACCOUNTS, JSON.stringify(t));
'`)

  script(dir, 'pgrep', `ARGV="$*" node -e '
const t = JSON.parse(require("fs").readFileSync(process.env.ACCOUNTS, "utf8"));
const uid = process.env.ARGV.split(" ")[1];
process.exit((t.running ?? []).includes(Number(uid)) ? 0 : 1);
'`)
  script(dir, 'userdel', `ARGV="$*" node -e '
const fs = require("fs"); const t = JSON.parse(fs.readFileSync(process.env.ACCOUNTS, "utf8"));
const name = process.env.ARGV.split(" ").pop();
const uid = t.byName[name]; if (uid === undefined) process.exit(6);
delete t.byName[name]; delete t.byUid[String(uid)]; delete t.groups[name];
t.deleted = [...(t.deleted ?? []), name];
fs.writeFileSync(process.env.ACCOUNTS, JSON.stringify(t));
'`)
  script(dir, 'groupdel', `ARGV="$*" node -e '
const fs = require("fs"); const t = JSON.parse(fs.readFileSync(process.env.ACCOUNTS, "utf8"));
delete t.groups[process.env.ARGV.split(" ").pop()];
fs.writeFileSync(process.env.ACCOUNTS, JSON.stringify(t));
'`)

  return { dir, table }
}

async function withProvisioning(run) {
  const { dir, table } = makeBin()
  writeFileSync(table, JSON.stringify(ACCOUNTS))
  const savedPath = process.env.PATH
  const savedTable = process.env.ACCOUNTS
  process.env.PATH = `${dir}:${savedPath}`
  process.env.ACCOUNTS = table
  const { LocalSpawner } = await import('../lib/supervisor/orchestrator.js')
  try {
    await run(LocalSpawner, dir)
  } finally {
    process.env.PATH = savedPath
    if (savedTable === undefined) delete process.env.ACCOUNTS
    else process.env.ACCOUNTS = savedTable
    rmSync(dir, { recursive: true, force: true })
  }
}

function spawner(LocalSpawner, uid, username, uidOwners = {}) {
  const config = {
    dataRoot: '/tmp/dsh-provision-test',
    isolationMode: 'account',
    portGuard: false,
    baseUid: 100000,
    baseDomain: '',
    enablePatch: false,
    resourceScopes: false,
    spawnAsUserCommand: ['/usr/bin/setpriv'],
    dshCommand: ['dsh'],
  }
  return new LocalSpawner(
    config,
    async () => null,
    async () => uid,
    {
      findUserById: async () => ({ id: 'tenant-1', username, uid }),
      findUserByUid: async (value) => uidOwners[value],
    },
  )
}

async function attempt(LocalSpawner, uid, username, uidOwners) {
  // The SSO exchange calls this same entry point, so a conflict fails the login.
  const instance = spawner(LocalSpawner, uid, username, uidOwners)
  return instance.ensureLinuxAccount('tenant-1')
}

const read = () => JSON.parse(execFileSync('cat', [process.env.ACCOUNTS], { encoding: 'utf8' }))
const seed = (table) => writeFileSync(process.env.ACCOUNTS, JSON.stringify(table))

test('provisioning: a free uid creates a namespaced cm- account', async () => {
  await withProvisioning(async (LocalSpawner) => {
    await attempt(LocalSpawner, 100010, 'alice')
    const table = read()
    assert.equal(table.byName['cm-alice'], 100010)
    assert.equal(table.groups['cm-alice'], 100010)
    assert.equal(table.byName.alice, undefined)
  })
})

test('provisioning: an existing match is idempotent', async () => {
  await withProvisioning(async (LocalSpawner) => {
    await attempt(LocalSpawner, 100010, 'alice')
    await attempt(LocalSpawner, 100010, 'alice')
    assert.equal(read().byName['cm-alice'], 100010)
  })
})

test('provisioning: a tenant created before the prefix keeps its plain account', async () => {
  await withProvisioning(async (LocalSpawner) => {
    seed({ byName: { alice: 100010 }, byUid: { 100010: 'alice' }, groups: { alice: 100010 } })
    await attempt(LocalSpawner, 100010, 'alice')
    const table = read()
    assert.equal(table.byName.alice, 100010)
    assert.equal(table.byName['cm-alice'], undefined)
  })
})

test('provisioning: a host account with the same plain name no longer blocks the tenant', async () => {
  // The production case: "adriano" already existed on the host with another uid.
  await withProvisioning(async (LocalSpawner) => {
    seed({ byName: { adriano: 1001 }, byUid: { 1001: 'adriano' }, groups: { adriano: 1001 } })
    await attempt(LocalSpawner, 100010, 'adriano')
    const table = read()
    assert.equal(table.byName.adriano, 1001, 'the host account is untouched')
    assert.equal(table.byName['cm-adriano'], 100010)
  })
})

test('provisioning: a stale cm- account of a removed tenant is recovered', async () => {
  await withProvisioning(async (LocalSpawner) => {
    seed({ byName: { 'cm-alice': 100008 }, byUid: { 100008: 'cm-alice' }, groups: { 'cm-alice': 100008 } })
    await attempt(LocalSpawner, 100010, 'alice')
    const table = read()
    assert.deepEqual(table.deleted, ['cm-alice'])
    assert.equal(table.byName['cm-alice'], 100010)
  })
})

test('provisioning: a cm- account whose uid another tenant holds is a conflict', async () => {
  await withProvisioning(async (LocalSpawner) => {
    seed({ byName: { 'cm-alice': 100008 }, byUid: { 100008: 'cm-alice' }, groups: { 'cm-alice': 100008 } })
    await assert.rejects(
      () => attempt(LocalSpawner, 100010, 'alice', { 100008: { id: 'other', username: 'other', uid: 100008 } }),
      (error) => error.name === 'ProvisioningConflict' && error.mismatch === 'uid' && error.actual === 100008,
    )
    assert.equal(read().byName['cm-alice'], 100008, 'the account is kept')
  })
})

test('provisioning: a cm- account with running processes is a conflict', async () => {
  await withProvisioning(async (LocalSpawner) => {
    seed({ byName: { 'cm-alice': 100008 }, byUid: { 100008: 'cm-alice' }, groups: { 'cm-alice': 100008 }, running: [100008] })
    await assert.rejects(
      () => attempt(LocalSpawner, 100010, 'alice'),
      (error) => error.name === 'ProvisioningConflict' && error.mismatch === 'uid',
    )
  })
})

test('provisioning: a cm- account outside the tenant range is a conflict', async () => {
  await withProvisioning(async (LocalSpawner) => {
    seed({ byName: { 'cm-alice': 1002 }, byUid: { 1002: 'cm-alice' }, groups: { 'cm-alice': 1002 } })
    await assert.rejects(
      () => attempt(LocalSpawner, 100010, 'alice'),
      (error) => error.name === 'ProvisioningConflict' && error.mismatch === 'uid',
    )
  })
})

test('provisioning: a uid already owned by another name is a conflict', async () => {
  await withProvisioning(async (LocalSpawner) => {
    seed({ byName: { bob: 100010 }, byUid: { 100010: 'bob' }, groups: { bob: 100010 } })
    await assert.rejects(
      () => attempt(LocalSpawner, 100010, 'alice'),
      (error) => error.name === 'ProvisioningConflict' && error.mismatch === 'name',
    )
  })
})

test('provisioning: a slug too long for a Linux name falls back to cm-<uid>', async () => {
  const { linuxAccountName } = await import('../lib/supervisor/orchestrator.js')
  assert.equal(linuxAccountName('alice', 100010), 'cm-alice')
  assert.equal(linuxAccountName('a'.repeat(30), 100010), 'cm-100010')
})
