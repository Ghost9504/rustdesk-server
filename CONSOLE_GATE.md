# Console ticket gate (RAK REMOTE SERVER)

hbbs only brokers a connection when the requester carries a valid ticket from the rd-console
(`POST /api/ticket`) for the target device. Stock clients send no ticket and are refused.

Environment variables (set before starting `hbbs.exe`):

| Name | Value |
|---|---|
| `CONSOLE_JWT_SECRET` | the same value as `JWT_SECRET` in the console's `.env` (at least 32 characters) |
| `CONSOLE_GATE` | `soft`: only log what would be refused. `Y`: refuse. Unset: off, hbbs behaves like stock |

How it works: the ticket (a JWT signed by the console, valid 60 s, bound to the target ID) travels in the
`licence_key` field as `<server key>|<ticket>`. hbbs checks signature, expiry, type and target ID, then
strips the ticket before anything is passed on to the device. Nothing in `hbb_common` is changed.

Limits:
* Direct IP connections never reach hbbs. The device's own check (client option `console-authorize`) covers those.
* hbbr (the relay) is not gated: a relay session only pairs when hbbs told the device about it.
* A refused client sees "Key mismatch" (the protocol has no text for this).
* Tickets are not single use here (a relay fallback sends the same ticket twice); the device enforces single use.

Tested: 5 unit tests, plus an end-to-end run of the real `hbbs` binary against a hand-built protocol client
and a ticket signed by the Node `jsonwebtoken` library (no ticket, wrong device, expired, wrong secret,
user token, wrong key all refused; valid ticket passes; gate off behaves like stock). Not tested: the
Windows build, and a real RAK REMOTE SERVER client connecting.
