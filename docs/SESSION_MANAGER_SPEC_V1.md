# NOC-SSH-Bot - Session Manager Specification v1.0

Status: APPROVED

## Approved configuration

- MAX_ACTIVE_SESSIONS=5
- MAX_SESSIONS_PER_ADMIN=3
- SESSION_IDLE_TIMEOUT=30m

## Architecture

Telegram Bot
-> Telegram Authorization
-> Session Manager
-> Inventory Resolver
-> Persistent Go SSH connection to gateway
-> Interactive SSH shell / PTY
-> Telnet to inventory-validated device IP
-> Device CLI
-> RAW_OUTPUT to Telegram

This is SSH-to-gateway followed by interactive Telnet-to-device.
It is not SSH jump-host tunneling to the device.

## Session isolation

- Model A: one independent SSH connection and interactive terminal per device session.
- One active session per device.
- Session ownership is enforced.
- Global and per-admin limits are enforced atomically.
- All failure paths release reservations and resources.

## Authorization

- Validate Telegram sender From.ID.
- Require an authorized administrator.
- Require private chat for administrative terminal interactions.
- Free-form CLI is permitted only inside an authenticated device terminal.
- Arbitrary local or gateway shell execution is prohibited.

## Target validation

- All device targets must resolve through inventory.
- User-supplied IP addresses must match registered inventory records.
- Gateway, port, vendor, model and firmware are inventory-controlled.
- Telnet commands are generated internally from validated values.

## SSH security

- Verify gateway host keys.
- Never use InsecureIgnoreHostKey in production.
- Keep credentials out of logs and transcripts.
- Reject changed or unknown host keys unless explicitly enrolled.

## Terminal behavior

- Persistent SSH connection and interactive PTY.
- Coordinated terminal reader and writer.
- Serial command execution per session.
- Device-specific prompt profiles.
- Support asynchronous output, pagination and interactive prompts.
- Do not report command completion until a known prompt is detected.
- Long-running commands must not automatically terminate the session.

## Telnet behavior

- Telnet runs from the gateway to the inventory-validated device.
- Username and password are entered interactively.
- Credentials must not be logged, echoed to Telegram or retained in transcripts.
- Telnet plaintext transport risk must be controlled by network restrictions.

## Output and audit

- RAW_OUTPUT is the default.
- Preserve output order and content when splitting Telegram messages.
- Apply explicit buffer overflow handling.
- Audit operator, target, timestamp, command and result.
- Redact credentials and sensitive command values.
- Do not silently discard output.

## Lifecycle

NEW -> AUTHORIZING -> RESOLVING_INVENTORY -> SSH_CONNECTING
-> SHELL_STARTING -> TELNET_CONNECTING -> DEVICE_LOGIN
-> READY <-> BUSY -> CLOSING -> CLOSED

Failed connections must enter cleanup.
Device locks and capacity reservations must always be released.

## Timeout defaults

- SESSION_IDLE_TIMEOUT=30m (approved)
- SSH_CONNECT_TIMEOUT=15s (implementation default)
- TELNET_CONNECT_TIMEOUT=15s (implementation default)
- DEVICE_LOGIN_TIMEOUT=60s (implementation default)

No hard command timeout may automatically destroy an otherwise valid session.

## Recovery

- SSH failure: close session and release resources.
- Host key mismatch: reject connection.
- Telnet failure: close SSH session.
- Login failure: report failure without exposing credentials.
- Unknown prompt: enter recovery state.
- Gateway disconnect: mark session dropped and clean up.
- Bot restart: old sessions are considered interrupted; no automatic reconnect.
- Idle timeout: disconnect and release resources.

## Implementation phases

1. Project foundation and configuration.
2. Telegram authorization and inventory.
3. Persistent SSH and interactive PTY.
4. Telnet and device login.
5. Session Manager and concurrency.
6. Telegram CLI, RAW_OUTPUT and audit.
7. Integration tests and deployment.

## Project boundary

This project adopts Lifailon/ssh-bot as its upstream foundation.
It is independent from the separate NOC-Automation project.
The upstream directory and upstream baseline must remain unchanged.
