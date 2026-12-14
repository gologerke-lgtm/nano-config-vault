# nano-config-vault

Zero-dependency AES-256-GCM encrypted secrets vault, `.env` exporter, and Bearer-authenticated HTTP configuration server for Node.js.

## Features
- **Authenticated Encryption at Rest**: Encrypts secrets on disk using PBKDF2-SHA256 key derivation and AES-256-GCM authentication tags.
- **CLI & Dotenv Export**: Manage secrets from the CLI (`set`, `get`, `list`, `export-env`) with zero external dependencies.
- **Authenticated Config Server**: Serve live secrets as JSON (`GET /config`) or `.env` (`GET /config/dotenv`) behind timing-safe Bearer authentication.

## Usage
Set secrets with `node bin/cli.js set API_KEY secret123 --key my-master-key`, start the server with `node bin/cli.js serve --port 8170 --key my-master-key`, and run tests with `npm test`.
