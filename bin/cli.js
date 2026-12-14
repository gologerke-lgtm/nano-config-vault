#!/usr/bin/env node
const { parseArgs } = require("node:util");
const { ConfigVault, VaultServer } = require("../src/vault");

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    port: { type: "string", short: "p", default: "8170" },
    file: { type: "string", short: "f", default: "./secrets.vault.json" },
    key: { type: "string", short: "k", default: process.env.VAULT_MASTER_KEY || "" },
    help: { type: "boolean", short: "h", default: false }
  }
});

if (values.help || !values.key) {
  console.log(`Usage: nano-vault <command> [args] --key <masterKey> [options]

Commands:
  serve                      Start authenticated HTTP config server (default)
  set <KEY> <VALUE>          Encrypt and store a secret in the vault file
  get <KEY>                  Decrypt and print a single secret value
  list                       List stored secret keys
  export-env                 Print decrypted secrets in .env format

Options:
  -p, --port <number>        HTTP server listen port (default: 8170)
  -f, --file <path>          Encrypted vault JSON path (default: ./secrets.vault.json)
  -k, --key <secret>         Master encryption key (or VAULT_MASTER_KEY env var)
  -h, --help                 Show this help message
`);
  process.exit(values.help ? 0 : 1);
}

const cmd = positionals[0] || "serve";
const vault = new ConfigVault({ filePath: values.file, masterKey: values.key });

if (cmd === "set") {
  vault.set(positionals[1], positionals[2] ?? "");
  console.log("Saved " + positionals[1]);
} else if (cmd === "get") {
  const val = vault.get(positionals[1]);
  if (val === undefined) process.exit(1);
  console.log(val);
} else if (cmd === "list") {
  console.log(vault.keys().join("\n"));
} else if (cmd === "export-env") {
  process.stdout.write(vault.toDotEnv());
} else {
  const srv = new VaultServer({ port: Number(values.port), vault, apiToken: values.key });
  srv.start().then((addr) => {
    console.log("nano-config-vault listening on http://127.0.0.1:" + addr.port);
  });
  process.on("SIGINT", async () => {
    await srv.stop();
    process.exit(0);
  });
}
