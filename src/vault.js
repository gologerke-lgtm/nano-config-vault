const fs = require("node:fs");
const http = require("node:http");
const crypto = require("node:crypto");
const path = require("node:path");

function deriveKey(masterKey, salt) {
  if (!masterKey || String(masterKey).length < 8) {
    throw new Error("Master key must be at least 8 characters");
  }
  return crypto.pbkdf2Sync(String(masterKey), salt, 100000, 32, "sha256");
}

function encryptObject(obj, masterKey) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveKey(masterKey, salt);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    version: 1,
    alg: "aes-256-gcm",
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    data: ciphertext.toString("base64"),
    updatedAt: new Date().toISOString()
  };
}

function decryptObject(envelope, masterKey) {
  const salt = Buffer.from(envelope.salt, "base64");
  const iv = Buffer.from(envelope.iv, "base64");
  const tag = Buffer.from(envelope.tag, "base64");
  const ciphertext = Buffer.from(envelope.data, "base64");
  const key = deriveKey(masterKey, salt);

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plaintext.toString("utf8"));
}

class ConfigVault {
  constructor(opts = {}) {
    if (!opts.masterKey) throw new Error("masterKey is required");
    this.masterKey = opts.masterKey;
    this.filePath = opts.filePath ? path.resolve(opts.filePath) : null;
    this.secrets = {};
    if (this.filePath && fs.existsSync(this.filePath)) {
      this.load();
    }
  }

  set(key, value) {
    if (!key) throw new Error("Secret key is required");
    this.secrets[String(key)] = value;
    if (this.filePath) this.save();
    return value;
  }

  get(key) {
    return this.secrets[String(key)];
  }

  delete(key) {
    const existed = Object.prototype.hasOwnProperty.call(this.secrets, key);
    if (existed) {
      delete this.secrets[key];
      if (this.filePath) this.save();
    }
    return existed;
  }

  keys() {
    return Object.keys(this.secrets).sort();
  }

  getAll() {
    return { ...this.secrets };
  }

  toDotEnv() {
    return this.keys()
      .map((k) => {
        const raw = String(this.secrets[k] ?? "");
        const safe = /[\s#"']/.test(raw) ? JSON.stringify(raw) : raw;
        return k + "=" + safe;
      })
      .join("\n") + (this.keys().length > 0 ? "\n" : "");
  }

  save() {
    if (!this.filePath) throw new Error("filePath is required to save vault");
    const envelope = encryptObject(this.secrets, this.masterKey);
    fs.writeFileSync(this.filePath, JSON.stringify(envelope, null, 2));
  }

  load() {
    if (!this.filePath || !fs.existsSync(this.filePath)) return 0;
    const envelope = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
    this.secrets = decryptObject(envelope, this.masterKey);
    return Object.keys(this.secrets).length;
  }
}

class VaultServer {
  constructor(opts = {}) {
    this.port = Number(opts.port ?? 8170);
    this.apiToken = opts.apiToken || opts.masterKey;
    this.vault = opts.vault || new ConfigVault(opts);
    this.server = http.createServer((req, res) => this.#handle(req, res));
  }

  #isAuthorized(req) {
    const auth = req.headers.authorization || "";
    if (!auth.startsWith("Bearer ")) return false;
    const token = auth.slice("Bearer ".length).trim();
    const a = Buffer.from(token);
    const b = Buffer.from(String(this.apiToken));
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }

  async #handle(req, res) {
    if (req.url === "/health" && req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "ok", keyCount: this.vault.keys().length }));
      return;
    }

    if (!this.#isAuthorized(req)) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    if (req.url === "/config" && req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ secrets: this.vault.getAll() }, null, 2));
      return;
    }

    if (req.url === "/config/dotenv" && req.method === "GET") {
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
      res.end(this.vault.toDotEnv());
      return;
    }

    const itemMatch = /^\/config\/([^/]+)$/.exec(req.url || "");
    if (itemMatch) {
      const key = decodeURIComponent(itemMatch[1]);

      if (req.method === "GET") {
        const val = this.vault.get(key);
        if (val === undefined) {
          res.writeHead(404, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Secret not found" }));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ key, value: val }));
        return;
      }

      if (req.method === "PUT" || req.method === "POST") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
          this.vault.set(key, body.value);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ok: true, key }));
        } catch (err) {
          res.writeHead(400, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: err.message }));
        }
        return;
      }

      if (req.method === "DELETE") {
        const deleted = this.vault.delete(key);
        res.writeHead(deleted ? 200 : 404, { "content-type": "application/json" });
        res.end(JSON.stringify({ deleted }));
        return;
      }
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  }

  start() {
    return new Promise((resolve) => {
      this.server.listen(this.port, () => resolve(this.server.address()));
    });
  }

  stop() {
    return new Promise((resolve) => {
      this.server.closeAllConnections?.();
      this.server.close(() => resolve());
    });
  }
}

module.exports = { ConfigVault, VaultServer, encryptObject, decryptObject };
