const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { ConfigVault, VaultServer } = require("../src/vault");

const execFileAsync = promisify(execFile);

test("ConfigVault encrypts with AES-256-GCM on disk and rejects wrong master key", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nano-vault-"));
  const vaultFile = path.join(tmpDir, "prod.vault.json");

  const vault = new ConfigVault({ filePath: vaultFile, masterKey: "super-secret-master-key" });
  vault.set("DATABASE_URL", "postgres://user:pass@localhost:5432/app");
  vault.set("API_KEY", "sk_live_12345");

  const diskRaw = fs.readFileSync(vaultFile, "utf8");
  assert.equal(diskRaw.includes("sk_live_12345"), false);

  assert.throws(() => new ConfigVault({ filePath: vaultFile, masterKey: "wrong-master-key" }));

  const reopened = new ConfigVault({ filePath: vaultFile, masterKey: "super-secret-master-key" });
  assert.equal(reopened.get("DATABASE_URL"), "postgres://user:pass@localhost:5432/app");
  assert.match(reopened.toDotEnv(), /API_KEY=sk_live_12345/);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("VaultServer requires Bearer auth and serves JSON + dotenv endpoints", async () => {
  const srv = new VaultServer({ port: 0, masterKey: "vault-token-999" });
  const addr = await srv.start();
  const base = "http://127.0.0.1:" + addr.port;

  const unauth = await fetch(base + "/config");
  assert.equal(unauth.status, 401);

  const headers = {
    authorization: "Bearer vault-token-999",
    "content-type": "application/json"
  };

  const putRes = await fetch(base + "/config/JWT_SECRET", {
    method: "PUT",
    headers,
    body: JSON.stringify({ value: "my-jwt-signing-key" })
  });
  assert.equal(putRes.status, 200);

  const getRes = await fetch(base + "/config/JWT_SECRET", { headers });
  assert.deepEqual(await getRes.json(), { key: "JWT_SECRET", value: "my-jwt-signing-key" });

  const envRes = await fetch(base + "/config/dotenv", { headers });
  assert.equal(await envRes.text(), "JWT_SECRET=my-jwt-signing-key\n");

  await srv.stop();
});

test("CLI --help exits 0 and prints usage", async () => {
  const { stdout } = await execFileAsync(process.execPath, ["bin/cli.js", "--help"], { encoding: "utf8" });
  assert.match(stdout, /Usage: nano-vault/);
});
