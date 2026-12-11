# LINEJS for Muse

## Before touching the account

- Read this repository's README before the first LINE task in a conversation. It holds the wrapper path, the proxy fix and the verified state.
- Run `bin/line auth status --json` from this repository first. Reuse a working profile and never log in again just to check.
- Tell the user plainly, before any first login, that LINEJS is unofficial, may violate LINE's terms and can get the account restricted. Let the user choose which account connects, and suggest a sub account for the first test.
- The user mainly uses Muse from a smartphone. Login must work phone-only: email plus password as the main route, QR image saved to the photo library and read from LINE's QR reader library as the password-free alternative.
- Never call this product by any other AI product's name. It is Muse.

## Reading chats

- Resolve people to MIDs with `contacts list --json` and match the display name to who the user meant before reading or sending.
- Read only the chats the task needs with `chats list --json` and `chats messages <chatId> --json`. Summarise other people's messages for the user and never forward them to a third party.
- Discover unfamiliar commands with `commands --json` and `help <command>` instead of guessing arguments.

## Sending messages

- Show the exact recipient and exact text and get the user's go-ahead before sending, unless the user just dictated that exact message to that exact person.
- Send with `chats send <mid> --text "<text>" --json`, then re-read the chat to verify before reporting it sent.
- Re-read before any retry after an uncertain failure, so nothing is sent twice.
- Confirm explicitly before unsending, leaving a chat, kicking, blocking or logging out, naming the target each time.
- Keep volume human and stop on any rate-limit or restriction error. Never bulk-send or automate replies to strangers.

## Watching for messages

- Prefer a scheduled poll of `chats messages` over holding `line listen` open, because a listener can suppress the phone's push notifications.
- Run a listener only when the user asked to watch, with a stop condition they agreed to, and tell them about the notification effect.

## Available connectors

- This repository's README for the CLI wrapper, MCP server, login flow and safety rules.
- Use `muse.connector_search` to find other connectors and `muse.skill_search` to find related skills.
- If nothing here fits, look on the web for a maintained API or MCP server and set it up with [Custom Connectors and MCPs](/opt/muse/skills/custom-connector-setup/SKILL.md), or build a custom connector.
