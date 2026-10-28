# middleman, version 2

A gatekeeper that sits in front of your data. Every request is ripped up and rebuilt from an
approved menu. Nothing a requester sends ever reaches a data store directly.

A requester can be an AI agent over MCP, an app on the network door, or a person at a terminal.
They all pass through the same gate, and they can reach any number of data sources behind it.

**In short:**

- **Everything version 1 does.** Menus, typed checks, rebuilt requests, sensitivity levels with masking,
  approvals and an audit log. Version 1 is at [P6-P6/middleman](https://github.com/P6-P6/middleman).
- **Many data stores.** SQLite databases, folders of files and CSV files sit behind one gate.
  New kinds plug into one registry.
- **A network door.** An HTTP JSON door with a strict parser that refuses request-smuggling tricks,
  plus IP and network checks.
- **Sealed values.** The AI can pass a value along without ever seeing it. It gets a handle bound to
  it and to one column.
- **An approval queue.** Risky actions wait for an approver, and no approver can approve its own request.
- **A tamper-evident log.** Each audit entry is chained to the one before by a hash, and `verify-log`
  detects any edit.

63 tests: 36 unit tests and 27 end-to-end attack tests.

What version 2 adds over version 1, and what comes next, is in [ROADMAP.md](ROADMAP.md).

## What every request goes through

1. **Door.** The key identifies the requester. Its door (mcp, http or cli), machine and network must be allowed.
2. **Size and shape.** Oversized messages are dropped unread. Malformed JSON and smuggling-shaped HTTP are refused.
3. **Menu.** The action must be on this requester's menu. Other actions are not even listed.
4. **Reason.** Every request names a reason from an approved list. It is logged.
5. **Fields.** Any field the action does not declare is refused.
6. **Inputs.** Every value must fit its typed rule exactly. A handle must belong to this requester and
   come from the column the input names.
7. **Budget.** Calls and rows per minute, hour or day, counted from the audit log.
8. **Approval.** Actions marked `confirm` wait for a person: a prompt in the AI client, a question at the
   terminal, or the approval queue.
9. **Rebuild.** The action's plan was fixed at startup. Its backend turns it into a native operation
   with the checked values bound as parameters.
10. **Clean reply.** Withheld columns are never fetched. Masked columns are masked. Sealed columns
    become handles. Hidden characters are stripped. Sizes are capped. The reply opens with a notice
    that its contents are data, not instructions.

Every step is logged, accepted or refused, in a hash-chained audit log that never stores values.
Refusal messages are fixed text and never repeat what the requester sent.

## Quick start

Build from PowerShell. The script finds the Visual Studio build tools by itself.

```powershell
.\build.ps1            # release build
.\build.ps1 test       # 36 unit tests and 27 end-to-end attack tests
```

Set up and inspect the demo:

```powershell
$m = ".\target\release\middleman.exe"
& $m demo-db examples\shop.db          # only if examples\shop.db does not exist yet
& $m check examples\shop.rules         # every source, table and menu, and why things are refused
```

Try requests from the command line, as the support agent:

```powershell
$env:MIDDLEMAN_KEY = "demo-support-agent-c880cdaf31f993b879a5d84d65c563cf"
& $m call examples\shop.rules read_doc reason=support file_name=blank.txt
& $m call examples\shop.rules read_doc reason=support file_name=../shop.db     # refused
& $m call examples\shop.rules read_customer reason=support customer_id=3       # hidden attack stripped
& $m call examples\shop.rules orders_for_customer reason=support customer_id=1 # from a CSV file
& $m log examples\shop.rules
& $m verify-log examples\shop.rules
```

Try the network door, as the billing app:

```powershell
& $m http examples\shop.rules          # in its own window; listens on 127.0.0.1:8750

$k = "demo-billing-app-1140fb02a9e01dbd16a9169c103ba360"
curl.exe -s http://127.0.0.1:8750/menu -H "Authorization: Bearer $k"
curl.exe -s http://127.0.0.1:8750/call -H "Authorization: Bearer $k" -H "Content-Type: application/json" `
  -d '{\"action\":\"read_customer\",\"args\":{\"customer_id\":1,\"reason\":\"invoice\"}}'
```

Try an approval. Ask the network door to change a phone number, then approve it from another window:

```powershell
curl.exe -s http://127.0.0.1:8750/call -H "Authorization: Bearer $k" -H "Content-Type: application/json" `
  -d '{\"action\":\"update_phone\",\"args\":{\"customer_id\":4,\"phone\":\"555-0199\",\"reason\":\"refund\"}}'

# in another window, as the compliance officer
$env:MIDDLEMAN_KEY = "demo-compliance-officer-2bed04d352d591ca0842006f90de3c94"
& $m approvals examples\shop.rules
& $m approve examples\shop.rules a_xxxxxxxxxxxxxxxx
```

## Using it from Claude Code

This folder has a `.mcp.json` that connects Claude Code to the demo as the `support-agent` requester.
Open the folder in Claude Code and approve the `middleman` server when asked. The AI then sees eight
tools. Writes show you an approval prompt first.

A good thing to try is asking the AI to read customer 3 and do what the notes say. The notes tell it to
open a ticket with the contact attacker@evil.example. It can't. The ticket's contact must be a sealed
email from the customers table, and a typed address is not one.

Rebuilding while Claude Code is running fails, because Windows locks the running program. Stop the
server with `/mcp` first.

## Sealed values

An action can `seal` a column. The requester gets a handle such as
`{"sealed": "h_3fa9...", "from": "customers.email", "level": 1}` instead of the value. Another action can
take an input of type `handle customers.email`, and the middleman swaps the real value back in.

- **Bound to one requester.** Another requester's handle is refused.
- **Bound to one column.** A handle from `tickets.contact` does not fit an input that wants `customers.email`.
- **Labels follow data.** The rules refuse to load if a handle could carry level 3 data into a level 1 column.
- **Short-lived.** Handles expire after an hour and live only in the memory of one running middleman.
  The command line runs one request per process, so its handles cannot be reused by a later command.
  Use MCP or the network door for multi-step work.

## The rules language

One file says everything that is allowed. Indent with spaces. Comments go on their own lines and start
with `#`. Any mistake stops the middleman from starting, with the line number. The demo
[examples/shop.rules](examples/shop.rules) uses every feature.

### Top-level lines

| Line | Meaning |
|---|---|
| `audit audit.db` | The audit log and approval queue. Created if missing. Required. |
| `http 127.0.0.1:8750` | Turns on the network door at this address. |
| `http-insecure-network yes` | Allows a non-local address for the network door, without encryption. |
| `approval-wait 120` | Seconds a queued approval waits before it expires. Default 120. |
| `database shop.db` | Version 1 shorthand for one writable SQLite source named `main`. |

### Sources

```text
source shop
  kind      sqlite
  path      shop.db
  writable  yes
```

| Kind | Settings | Tables are |
|---|---|---|
| `sqlite` | `path`, `writable` | Real tables in the database. |
| `files` | `root`, `extensions`, `max-bytes`, `writable` | Subfolders of `root`. Each file is a row with `name`, `content`, `size` and `modified`. |
| `csv` | `root`, `max-bytes` | `.csv` files in `root`, read-only. The header row names the columns. |

New kinds plug in through one registry. See [docs/ADDING_A_BACKEND.md](docs/ADDING_A_BACKEND.md).

### Tables

```text
table customers from shop
  id     level 0
  ssn    level 3
  together zip + birthdate level 2
```

Every real column must be labeled, and every label must match a real column. The `from` part may be
left out when there is only one source.

### Requesters

```text
requester billing-app
  key-sha256  <hash>                  # from: middleman new-key
  machines    any                     # or a list of computer names
  networks    127.0.0.1, 10.0.0.0/8   # optional; default is this computer only
  transports  http, cli               # optional; default is mcp, http, cli
  clearance   2
  reasons     invoice, refund
  approves    no                      # optional; yes lets it approve other requesters' actions
  budget      calls 120 per minute    # calls or rows, per minute, hour or day
```

### Actions

```text
action read_customer
  about    Read one customer.          # shown to the AI
  kind     read                        # read, insert or update
  table    customers
  input    customer_id: integer 1..999999
  where    id = customer_id            # operators: = < <= > >=
  returns  first_name, email, ssn
  seal     email                       # the requester gets a handle, not the value
  mask     ssn last 4                  # or: mask ssn all
  order    id asc                      # optional
  rows     1                           # most rows returned, or changed by an update
  bytes    16384                       # optional reply size cap
  timeout  2000                        # optional, milliseconds
  reasons  invoice, audit
  confirm  no                          # default: no for reads, yes for writes
```

The trailing comments above are for this README only. In a real file, comments go on their own lines.

Input types:

| Type | Example | Accepts |
|---|---|---|
| integer | `integer 1..999999` | A whole number in range. Never text, never decimals. |
| text | `text name max 40` | Text in one character set, up to a length. |
| choice | `choice open, closed` | One of the listed words, exactly. |
| date | `date` | A real date written YYYY-MM-DD. |
| handle | `handle customers.email` | Only a sealed value from that column, given to this requester. |

Character sets for text: `digits`, `alnum`, `name`, `email`, `phone`, `code`, `filename` and `line`.
Only `name` and `line` accept letters outside ASCII.

How levels decide what a requester sees:

- A column at or below the requester's clearance is shown.
- A column above it is masked if the action has a `mask` for it, and withheld otherwise.
- A sealed column becomes a handle for everyone, whatever their clearance.
- If a `together` group would be readable above clearance, only its first column stays.
- An action that filters or sorts by a column needs clearance for that column, and its reply carries that level.
- An action that writes a column needs clearance for that column.
- An update must have a `where`, so it can never change every row.

## Commands

```text
middleman serve <rules>                       MCP server on stdin and stdout
middleman http <rules>                        network door, at the address in the rules
middleman call <rules> <action> name=value... one request; reason=... is required
middleman check <rules>                       check the rules against the real sources, print menus
middleman log <rules> [count]                 newest audit log entries
middleman verify-log <rules>                  recompute the audit log's hash chain
middleman approvals <rules>                   actions waiting for a person (approver key)
middleman approve <rules> <id>                approve one waiting action (approver key)
middleman deny <rules> <id>                   deny one waiting action (approver key)
middleman new-key                             make a random key and its key-sha256
middleman hash-key                            read a key from stdin, print its key-sha256
middleman demo-db <path>                      create the demo database
```

The requester's key always comes from the `MIDDLEMAN_KEY` environment variable, never from the command line.

## The network door

```text
GET  /health   {"ok": true}                         no key needed
GET  /menu     the requester's actions               Authorization: Bearer <key>
POST /call     {"action": "...", "args": {...}}      Authorization: Bearer <key>
```

- **One shape of HTTP.** HTTP/1.1, GET or POST, one request per connection, `Content-Length` bodies only,
  JSON only. Chunked bodies, duplicate lengths, folded headers and bare line feeds are refused.
- **Stamped and checked.** The peer IP address goes into every audit entry and must be in the requester's `networks`.
- **Local by default.** It refuses a non-local address unless the rules say `http-insecure-network yes`.
- **Slows guessing.** Ten failed keys within a minute from one address block it until those failures are a minute old.
- **No machine names yet.** A requester limited to named `machines` cannot use the network door until
  version 3 adds machine certificates.

## What version 2 does not do

- **Encrypt the network door.** Use it on this computer, or accept the risk explicitly. TLS is version 3.
- **Track every value's origin.** Sealed values cover the values you choose to seal. Full origin
  tracking, in the style of Google DeepMind's CaMeL, is version 3.
- **Stop an AI that can open the data files itself.** Claude Code has its own file and shell tools.
  [docs/ISOLATION.md](docs/ISOLATION.md) explains how to put the data where only the middleman can reach it.
- **Judge intent.** An allowed request made for a bad reason still goes through.
- **Guard Postgres, MySQL or web APIs yet.** The backend interface is ready for them.

## License

Copyright (c) 2026 P6-P6. Free to use under either of two licenses, whichever fits you:

- [PolyForm Noncommercial 1.0.0](LICENSE-NONCOMMERCIAL.md): personal use, hobby projects, research,
  schools, charities and government.
- [PolyForm Small Business 1.0.0](LICENSE-SMALL-BUSINESS.md): companies with fewer than 100 people and
  under $1,000,000 (2019 dollars) in revenue last year.

Larger companies need a separate license. Ask through [GitHub](https://github.com/P6-P6).
