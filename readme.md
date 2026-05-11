# WebTerm

A web-based terminal emulator with built-in file manager, PTY shell access, and security features.

## Features

- Full PTY terminal via WebSocket (bash/zsh/sh)
- File manager: browse, upload, download (single + ZIP), delete
- Tab-based layout: terminal, files, or split view
- Terminal CWD syncs with file manager in real-time
- Drag & drop file upload with progress bar
- Session-based authentication with token rotation
- Rate-limited login (5 attempts/min per IP)
- Credentials via `.env` file (auto-generated on first run)
- WebSocket origin validation (CSWSH protection)
- Embedded `index.html` — single binary deployment

## Quick Start

### Download

```bash
git clone https://github.com/krondevs/webterm.git
cd webterm
```

### Run

```bash
go run .
```

On first run, a `.env` file is created automatically with a random password:

```
🔑 .env creado — usuario: admin / contraseña: <16-char-random>
```

Open http://localhost:8080 and log in.

### Build

```bash
go build -o webterm .
./webterm
```

## Configuration

Set via `.env` file (created automatically if missing):

| Variable | Default | Description |
|---|---|---|
| `ADMIN_USERNAME` | `admin` | Login username |
| `ADMIN_PASSWORD` | *(random 16 chars)* | Login password |

## Security

- **Rate limiting**: 5 failed login attempts per IP per minute (HTTP 429)
- **Session tokens**: 32-byte random, 8-hour expiry, stored server-side
- **Token in headers**: `X-Auth-Token` header, never in URLs (downloads use fetch + blob)
- **WebSocket origin check**: rejects cross-origin WebSocket connections
- **ANSI stripping**: escape sequences stripped server-side to prevent injection
- **`.env` permissions**: created with `0600`
- **No hardcoded secrets**: all credentials configurable via environment

## Tech Stack

- **Backend**: Go 1.26+, Gin, Gorilla WebSocket, creack/pty, godotenv
- **Frontend**: Vanilla JS, CSS custom properties
- **Dependencies**: minimal — only 4 external Go modules

## License

MIT
