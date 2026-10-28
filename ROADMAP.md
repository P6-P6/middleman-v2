# Roadmap

What the middleman needs next, in the order it should be built. Version 1 proved the core idea
on one SQLite database. Version 2 turns it into something that can guard more than one kind of
data and more than one kind of client.

## Version 2: what this version adds

### 1. Many sources, one gate
Version 1 was welded to SQLite. Version 2 puts every data store behind one small interface, so new
kinds of storage can latch on without touching the gate.

- **Sources.** A rules file can name any number of sources. Each source has a `kind` and its own settings.
- **Backend-neutral plans.** Actions compile into a plan that says what to read or write, never how.
  Each backend turns the plan into its own native form, such as SQL for SQLite or file operations for folders.
- **Built-in kinds.** `sqlite`, `files` and `csv`. The files kind guards a folder, which covers the original
  "read blank.txt" example from the first discussion.
- **A registry for new kinds.** Postgres, MySQL, HTTP APIs and anything else plug into one function.
  See [docs/ADDING_A_BACKEND.md](docs/ADDING_A_BACKEND.md).
- **Old rules still work.** The version 1 line `database shop.db` still means one SQLite source.

### 2. Sealed values: the AI can move data it cannot read
This is the practical answer to "the middleman can't tell who suggested a value."

- An action can `seal` a column. The requester gets an opaque handle instead of the value.
- Another action can take an input of type `handle customers.email`. It accepts only a handle that
  came from that exact column, for that same requester.
- A prompt injection that says "send this to attacker@evil.example" fails, because a typed address is
  not a handle from the customers table.
- Handles expire, are bound to one requester, and are never shown as values.

### 3. Labels follow data
- Writing a sealed value into a column with a lower level is refused when the rules load.
  Level 3 data can never be copied into a level 1 place.
- A reply's level includes the level of any column it filtered on.

### 4. A network door with IP tags
- `middleman http` serves a small JSON API for apps and services.
- The peer IP address is stamped on every request and checked against the requester's `networks` list.
- The HTTP parser is strict on purpose. It refuses chunked bodies, duplicate lengths, folded headers
  and oversized headers, which are the usual ingredients of request smuggling.
- It listens only on this computer unless the rules explicitly accept an unencrypted network.

### 5. Approvals that work without a chat window
- Apps and terminals without a person present can still run `confirm` actions.
- The request waits in an approval queue. An approver runs `middleman approve <id>` or `middleman deny <id>`.
- Approvers are requesters marked `approves yes`. No one can approve their own request.
- Unanswered requests expire and are refused.

### 6. A tamper-evident audit log
- Each entry stores a hash of the entry before it, forming a chain.
- `middleman verify-log` recomputes the chain and names the first entry that was altered.
- This catches edits made by anyone who bypasses the middleman and opens the log file directly.

### 7. Smaller things
- `middleman new-key` makes a strong random key and prints its hash.
- `transports` limits which doors a requester may use: mcp, http or cli.
- Randomized tests hammer the JSON, HTTP and rules parsers with garbage on every test run.

## Version 3: what comes after

These need either bigger design work or outside pieces, such as TLS libraries.

1. **TLS and machine certificates.** Real machine identity on the network door, so `machines` can be
   enforced over HTTP. Until then, a requester restricted to named machines cannot use HTTP at all.
2. **More backends.** Postgres and MySQL with connection pools, and an HTTP API backend with
   request templates. The interface is already in place.
3. **Row-bound handles.** A handle that can only be used with the same row it came from, such as
   "this email, only for a ticket about this customer."
4. **Full origin tracking.** Run the AI's loop inside the middleman, in the style of Google DeepMind's
   CaMeL, so every value carries where it came from, not only sealed ones.
5. **Policy simulation.** `middleman simulate` replays the audit log against a new rules file and shows
   what would change before you deploy it.
6. **Signed rules.** Refuse to start on a rules file that has not been signed by an administrator key.
7. **Key rotation.** Several valid keys per requester with expiry dates.
8. **An approvals screen.** A small local web page listing pending approvals, as an alternative to the CLI.
9. **Continuous fuzzing.** cargo-fuzz targets for every parser, run in CI with a nightly toolchain.
10. **Isolation by default.** A setup script that installs the middleman as a Windows service under its
    own account, so AI tools on the same computer cannot open the data files directly.
    [docs/ISOLATION.md](docs/ISOLATION.md) describes the manual steps for now.
