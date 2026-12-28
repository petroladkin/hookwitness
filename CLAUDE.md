# Hookwitness

Guidance for AI coding agents (and a concise orientation for humans).

Hookwitness is a self-hosted webhook catcher for developers, QA engineers and
AI agents: catch endpoints with a live UI, scriptable responses and fault
scenarios, pass/fail verdicts for request authentication (HMAC signatures in
GitHub/Stripe/Svix formats, bearer, basic) and JSON Schema payloads, Markdown
and HTML report export, a REST API and an MCP server. One Go binary with
sqlite, also shipped as a Docker image.

## Current state

`hookwitness serve` catches webhooks: endpoints are exact paths managed in the
web UI under the admin prefix (default `/admin`); every other path is caught
into the Unmatched register with a 404. An endpoint can be turned off
(`enabled`): it keeps everything, and its path is answered as unmatched
(outcome source `off`) until it is on again. The UI shows each endpoint's requests
live (SSE + HTMX) with the recorder strip (2 min, 10 min, 1 h or 6 h, every
kept request of the range from a UI-only marks route, the time before the
oldest kept request hatched "not kept") and the request detail. Each
endpoint's behaviour page scripts its answers: required-header checks, ordered
rules (every Nth, first N, random p%; by the endpoint's clock, started by
the first request after a reset: a window, a flap in seconds or requests, a
rate limit with a block; the first attempts of each event) with reply /
timeout / drop, a default reply, template variables (`RetryAfter`,
`Elapsed`, `Attempt` among them); the Rules tab shows the counter and the
clock's start, and its reset clears both; a reply body is a template or exact bytes
(`body_base64`); every request records its outcome (a reply body that is not
UTF-8 as base64). Authorization
checks (GitHub, Stripe, Standard Webhooks/Svix, generic HMAC, bearer, basic)
give each request pass / fail / n/v verdicts, optionally enforced, with
re-check; their secrets are write-only (signing keys sealed, tokens hashed).
JSON Schema checks validate bodies against the endpoint's schemas (one, any of
several, or picked by a body pointer or header with an optional default; verdicts pass / fail with problems / n/v /
n/c; offending paths marked in the body view); images in payloads declared
with contentMediaType image/* are decoded and checked, recorded in the
verdict, previewed under the body with a viewer, served by the API and shown
in reports. A schema can be drafted from caught bodies (`internal/schema`
`Draft`, offered on a request and the register, and by the API) and is
stored only when saved. The REST API core
(`<prefix>/api/v1`: endpoints list/create/read, behaviour GET/PUT with
ETag/If-Match, write-only secrets, request lists with long-poll `wait`, one
request) has the UI's access rules; reference in `docs/api.md`, an agent skill in
`skills/hookwitness`. User documentation in `docs/` (task by task, with
screenshots) and its Ukrainian twin in `docs/uk/`; the README keeps the pitch,
the quick start and links. Reports: a register's requests (all, a time range or
picked by number) download from the UI as Markdown, self-contained HTML or a
native PDF, with a summary (answers by class, verdicts per check, retry
groups, the strip of the range), optional header masking and an optional
section with the endpoint's setup at generation time (secrets by name,
kind and set / not set only). The REST API
covers the UI: endpoints (create, change path, delete), behaviour, secrets,
requests with filters (verdict, status, text in the body, a value at a
JSON pointer), bodies in lists and long-poll, the Unmatched register, the raw body,
images, clear, reset counter, re-check, reports, and its OpenAPI 3.1
description (`internal/api/openapi.json`, checked by tests); every time
in an answer has exactly three fraction digits. An MCP server
(`<prefix>/mcp`, Streamable HTTP, the API's access rules) gives agents
task-shaped tools over the REST API (`internal/mcp`), and `hookwitness mcp`
bridges stdio clients to it. `hookwitness
version`, reports, the UI and `/healthz` name the build as `<version>
(<commit>)` (the image from `dev` is `edge`); `hookwitness health` probes
`/healthz` (the container's health check). The admin (UI, REST API, MCP)
lives under the prefix on the catch listener, or on its own address
(`-admin-addr`, prefix `/` allowed there), where the catch listener keeps
only endpoints and `/healthz`; catch URLs come from `-public-url` or are
derived (`api.CatchURL`). Access: with no users the admin is open (a "no
login" line on every page, a start-up warning beyond loopback); the first
user (always an admin; from the Users page, `HOOKWITNESS_ADMIN_USER` +
`HOOKWITNESS_ADMIN_PASSWORD_FILE` at start, `hookwitness user add`, or the
API) turns login on for the UI, the API and MCP: browser sessions (cookie,
SameSite=Lax, idle 24 h, absolute 7 days), personal tokens
(`hkw_<id>_<secret>`, Bearer, shown once; skip the host check), a machine
token (`HOOKWITNESS_API_TOKEN_FILE`, closes the API and MCP even without
users), two roles (user, admin), a login limit per client address (IPv6
per /64; `-trusted-proxies`); a revoked token (or its user removed or
given another role) ends the live feeds, MCP waits and MCP sessions it
opened; token and user management needs a session; the
catcher replaces the session cookie's value in recorded `Cookie` headers.
Sign-in through OpenID Connect providers (Google, Entra ID, any provider
with discovery; `-oidc-providers` + `HOOKWITNESS_OIDC_<NAME>_*` env, the
client secret from a file, `-admin-url` for the redirect URI): code flow
with PKCE, state and nonce kept server-side, the ID token verified
(go-oidc); a pre-created user links by a verified email once (then by
issuer + subject), allowed domains per provider create `user`-role users
without a password; provider sign-in is off until a first admin exists;
users have an optional email, may have no password (a first one from a
sign-in under 10 minutes old), identities are unlinked by an admin or by
the user (never their own last way in), which ends their logins.
Replay: a caught request whose body was kept whole is sent again, byte for
byte (Host replaced in place unless kept), to a URL from the UI, the API
(`POST <prefix>/api/v1/requests/{id}/replays`) or MCP (`replay_request`), by an admin once login is on;
the target's answer is kept with the request (newest 50); link-local and
cloud-metadata addresses are refused on the address dialled, and
`-replay-allow` narrows the targets or turns replay off. Recorder in the
middle: an endpoint with a receiver (`forward`: URL without query or
userinfo, Host, TLS, timeout 30 s by default, a gateway error or the
default reply on failure) passes each request that passes its checks and
that no rule takes on to it, byte for byte, and answers with its answer
(up to 1 MiB, framed by the server, protected like any reply); a rule's
forward switch lets the receiver have its requests too; the exchange is
kept with the request (`forwards`, its body's first 64 KiB), the sender
leaving does not end it, 64 at once, `508` for a request back on the
server's own forward; a receiver at the admin, at the admin's own listener or
at an endpoint that has a receiver (itself included) is refused at save, and
a forward whose dialled address is this process's listener at such a target
is answered `508` (kind `loop`) before any byte is sent (`internal/selfguard`;
a proxy or a tunnel under a name other than `-public-url` / `-admin-url`, or an
address outside the process's network namespace, is not caught); the same target policy as replay; only an admin
changes a receiver once login is on (UI Receiver tab, API, MCP, setup
import), and once login is on only an admin changes anything else on an
endpoint that has a receiver (behaviour, secrets, on/off, retention, path,
counter, deletion, an import replacing it; a user gets `403
receiver_admin_only`, the UI disables the controls), with an open-relay warning; rows, the request page (Receiver
section), reports, the API (`forward`, `forward=` filter,
`/requests/{id}/forward`) and MCP show the receiver's side. Size limit:
with `-max-db-size` the minute tick (and a body over 1 MiB at once) drops,
globally and oldest first, normal bodies, then normal requests, then
anomalies' bodies, then anomalies, until the used pages are under 95 % of
it; pinned never; a dropped body keeps the request's metadata and verdicts
(`body_dropped`; replay refused, re-check notes it and keeps its order
mark, raw body and images 404), its replays' and receiver's answer
bodies go with it (`body_dropped`, 404); the endpoints page, `GET <prefix>/api/v1/storage` and MCP name the
size, the limit, pinned bytes and the volume's free space, with warnings on
every page. Setup files: an endpoint's setup (path,
behaviour, secret names and kinds, never values; `"hookwitness": 1`,
unknown fields refused) exports from the Behaviour page, Export all, `GET
<prefix>/api/v1/setup` and MCP `export_endpoint`, and imports (all or
none; a taken path replaced only when asked, keeping its requests, counter,
on/off state and the values of same-named secrets) through the import dialog
(review, other paths, optional secret values), `POST .../setup`, MCP
`import_endpoints`, `serve -import` / `HOOKWITNESS_IMPORT` at every start and
`hookwitness apply`; a secret without its value is "not set": its checks give
n/v "secret NAME not set" and never refuse. A container image (distroless, non-root, data
in the `/data` volume) is built, smoke-tested and published to GHCR by CI.
Release tags also get binaries: archives for linux and darwin × amd64 and
arm64 with `SHA256SUMS` and a provenance attestation, on a draft Release
the release step publishes (`make dist`).
Released: 0.1.0, 0.2.0 and 0.3.0 (`CHANGELOG.md`); the documentation tells users
to run the image `:0.3` (`TestDocsImageTag`), and `main` holds the tagged releases.
This section must describe what is true now — update it in the same change
that makes it false.

## Layout

- `cmd/hookwitness` — the command: subcommands `serve` (`-import` applies a
  setup file before listening), `health`, `mcp` (the stdio bridge,
  `-token-file`), `apply` (a setup file through the API, `-url`,
  `-token-file`), `user` (add / passwd / rm / list on the database, exit
  codes 0-4), `db compact` (server stopped), `version`; the first admin from the
  environment; signal handling; logger setup; wiring of the parts below.
- `internal/access` — who may use the admin: names, passwords, tokens
  (format, minting), sessions (ids hashed with SHA-256, lifetimes, the
  cookie), the login limiter (IPv6 keyed by its /64) and trusted proxies,
  the identity a request carries in its context (`With`, `From`, `Who` for
  logs), the `Authenticator` over the store and `internal/secret`
  (`StillValid`: a token's row and its owner's role, for streams and waits
  opened earlier; `OnChange`/`Changed`: told when this process revokes a
  token, removes a user or changes a role); emails (`CheckEmail`,
  `NameFromEmail`), the provider sign-in's flow cookie (`hookwitness_oidc`),
  a login of a user without a password checked against a dummy record.
- `internal/oidc` — OpenID Connect providers (coreos/go-oidc,
  x/oauth2): lazy discovery (retried after 30 s, refreshed after 24 h), the
  flows in progress in memory (single use, 10 minutes, at most 10 000),
  `Exchange` (the code with PKCE, the ID token's signature, iss, aud, exp,
  nonce, azp; `email_verified` or Entra's `xms_edov`); `oidctest` is a test
  provider (forged tokens, rotation, outages) that `scripts/oidcmock` serves
  for scripts; neither is in the server's package graph (a repoguard test).
- `internal/config` — `serve` settings from flags and `HOOKWITNESS_*` env
  (the admin's own address and the public URL validated with the rest;
  OpenID Connect providers from `HOOKWITNESS_OIDC_*`, every error naming
  its variable; `AdminOrigin`, `RedirectURI`).
- `internal/store` — sqlite (modernc.org/sqlite, no cgo): pragmas, embedded
  migrations in `internal/store/migrations/NNNN_name.sql`, applied in order and
  recorded in `schema_migrations`; a newer database schema is refused. New
  databases have incremental auto-vacuum (set once on the empty file by
  `initFile`, never by a pool pragma): clearing and deleting give space
  back at once, pruning by a housekeeping tick (`vacuum.go`, steps of 1024
  pages); `Compact` (`hookwitness db compact`, server stopped: a shared
  lock on `<db>.lock` while open, exclusive while compacting) converts an
  older database through a checked copy renamed into place (the copy made
  empty with mode 0600, the database's mode given when complete); a new
  database file is created 0600, an existing one keeps its mode.
  Users, sessions and tokens (`access.go`; the last admin guarded inside the
  write transaction); emails and provider identities (`identity.go`:
  `SignIn` links, creates or refuses in one write transaction; `Unlink`).
  The size limit (`evict.go`: `Evict` in batches under the writer's lock,
  a pass bounded by the requests it started with, moved up a few times
  when requests that arrived meanwhile hold work of an earlier step;
  `DropBodies`; `Usage` from used pages; `storage.go`: `Storage`, its
  warnings, the volume's space by statfs on Linux and macOS); the WAL cut
  back to `WALLimit` after checkpoints.
  Forwards (`forwards.go`: one exchange per request, stored with the
  final outcome in one transaction; the `forward=` filter reads the
  outcome).
  Endpoints and requests (`catch.go`; the rules' counter and their state,
  `endpoints.state`, read and written in the transaction that stores a
  request, with its attempt of its event, so decisions are exact under
  concurrency); imports (`import.go`: all or none); `endpoint_id` NULL is the Unmatched
  register; request ids are never reused (they are the SSE event ids);
  every outcome or verdict change takes the next value of one change
  sequence (`requests.change_seq`, in commit order), from which the live
  feed resumes (`Last-Event-ID: <request id>.<seq>`); the signatures kept
  requests carried, as keyed digests (`signature_seen`), so a passing
  signature that repeats an earlier kept request's gets a note (the
  result unchanged); order marks (`event_seen`) are compared only with
  marks of the same order definition (`order_def`).
- `internal/setup` — setup files: `Export` (secret names and kinds only),
  `Parse` (format marker and version, unknown fields refused, paths and
  behaviours validated), `Endpoint.Config` (a replace keeps the values of
  secrets with the same name and kind), `Apply` through
  `store.ImportEndpoints` (one transaction; a `Plan` says which taken paths
  to replace and gives sealed values typed at import).
- `internal/wire` — follows the raw HTTP/1.x stream of each connection to keep
  header lines in received order, case and repetition (net/http's map loses
  them). The root handler must `wire.Take` every request.
- `internal/server` — the root routers on the raw path (`/healthz`, admin
  prefix, everything else caught; no ServeMux cleaning): `New` for one
  listener, `CatchRoot` and `AdminRoot` when the admin has its own; graceful
  shutdown (`cmd/hookwitness` runs both listeners together).
- `internal/emulate` — pure decision logic for an endpoint's answer: config
  (JSON in `endpoints.config`), validation, required-header and
  authorization checks (`checks.go`: kinds, secrets list, `Verify`), rule
  conditions (`clock.go`: by time and state, `Decide` over the counter, the
  arrival, the stored state and the attempt; a rate rule's state keyed by
  its position and condition), text/template rendering (`guard.go`: the string builtins
  replaced with bounded ones, a byte budget per render, a render past its
  deadline stopped), the outcome record (JSON in
  `requests.outcome`). Verdicts go to `requests.verdict` / `verdicts`.
- `internal/auth` — pure verifiers of signatures and credentials, one-line
  reasons (never quoting a credential), constant-time compares; golden vectors in `testdata/auth`
  (published by the providers or computed with openssl — protected).
- `internal/schema` — pure, offline JSON Schema validation
  (santhosh-tekuri/jsonschema): an endpoint's schemas compiled together and
  referable by name, a loader that refuses every URL (the library would read
  local files), `format` asserted, problems as JSON pointers; compiled sets
  cached by content; `contentMediaType` image/* asserted through
  `internal/picture` and every declared image recorded (`images.go`, a walk
  over the compiled schema and the body). Scenario fixtures in
  `testdata/schema` (protected).
- `internal/picture` — images a request carries: base64 / data URL
  decoding, signature sniffing, full decode of PNG, JPEG, GIF, WebP
  (golang.org/x/image), HEIC/AVIF recognised only, SVG refused, 40 MP limit;
  decoding bounded by memory (`budget.go`: the decoded size estimated from
  the header, 128 MB per image, 256 MB per validation, each image decoded
  once, at most two decodes at once in the process, images shown remembered
  by digest);
  finding them in a request (schema verdicts, data:image strings, an image
  body) and reading one by JSON pointer.
- `internal/jsonptr` — JSON pointers (RFC 6901): parse, format, resolve;
  array indexes without a sign or a leading zero. Every lookup at a pointer
  (schema selection, problem paths, the `json=` filter, images) uses it.
- `internal/payload` — a body and a query prepared for people: JSON
  pretty-printed with tokens tagged (class, JSON pointer; indentation capped
  at 32 levels, no pointer past 128, so deep bodies stay small), the text test, the
  hex dump, query pairs; shared by the UI and the reports.
- `internal/report` — reports of caught requests (and, asked for, the
  endpoint's setup in words, `setup.go`, through `emulate`'s `words.go`
  shared with the behaviour page): Markdown, one HTML file
  (inline CSS, the UI's fonts as data URIs, a CSP that forbids requests, an
  SVG strip) and PDF (signintech/gopdf; Martian Mono and Atkinson
  Hyperlegible TTFs vendored in `internal/report/fonts/<name>/` with LICENSE
  and SOURCE). Requests come through a Source read twice (summary, then
  streamed with bodies); Markdown and HTML are byte-identical for the same
  input apart from the generation time — golden files in `testdata/report`
  (protected; `go test ./internal/report -update` after an intended change).
- `internal/secret` — the secret key (`HOOKWITNESS_SECRET_KEY` or `<db>.key`,
  0600, created atomically: a synced temporary file hard-linked into place), sealing signing keys (AES-256-GCM), hashing tokens (PBKDF2-SHA256),
  keyed fingerprints. Plain secret values never reach the store, the logs or
  a rendered page.
- `internal/catch` — records and answers caught requests (body limit, 413,
  404 + Unmatched keeping a body's first 64 KiB; bodies held at once bounded
  by `-max-inflight`, over it 503 "busy" without the body; a request the
  store cannot keep 503 with `Retry-After`, the error logged); runs checks, lets the store decide the rule inside the
  counter's transaction (exact under concurrency), then replies (with
  `Content-Security-Policy: sandbox` always, next to an endpoint's own
  policy, `nosniff` unless the endpoint sets it, and never a `Set-Cookie` of
  the admin's cookies, the login's or a provider sign-in's, also from a
  receiver: catch paths share the UI's origin), delays, holds
  (timeout) or
  resets (drop, SO_LINGER 0); holds end on shutdown. An endpoint with a
  receiver (`forward.go`): the request is stored pending, sent through
  `internal/forward`, and the exchange and the final outcome stored
  together (`store.FinishForward`); the answer passed back or the failure
  answer; a rule with the forward switch answers while the receiver gets
  it; a request on one of the server's own forward connections is a loop
  (508).
- `internal/live` — wake-ups for live feeds; feeds read what they missed from
  the store, so nothing is lost or repeated.
- `internal/api` — the JSON API under `<prefix>/api/v1`, mounted by
  `internal/web` behind its host check and cross-origin protection; one
  error shape, unknown fields refused, behaviour replaced with If-Match
  (store compare-and-set), secrets sealed by `emulate.SealSecret`, request
  lists wait on `internal/live`. Secret values never reach an answer or log.
  Routes are one table (`routes()`); `openapi.json` must document each — a
  test validates it against the official schema (`testdata/openapi`,
  third-party) and real answers against its schemas.
- `internal/mcp` — the MCP server (github.com/modelcontextprotocol/go-sdk):
  task-shaped tools that call the REST API's handler in-process (same
  validation, errors and access), mounted by `internal/web` at
  `<prefix>/mcp`; `wait_for_request` and `expect` chain the API's long-polls
  (rounds of 30 s) and end on cancellation, at shutdown and when the
  caller's token no longer stands, checked each round (a tool error); open
  sessions are tracked from `initialize` with their identity (and their
  slot, one owner: `hold`), closed when their token no longer stands (at
  once on `Changed`, else within 25 s: `Recheck`) and on shutdown
  (`Streamable.CloseSessions`, called by `StopStreams`), and
  capped (`-mcp-max-sessions`, default 32: a slot taken at `initialize`, 503
  over it); a request is at most `MaxRequest` (a 16 MiB setup file and its
  message; over it 413 from the SDK); results are a summary line and compact
  JSON, bodies cut at 16 KiB, an export at most 4 MiB (`MaxExport`, then an
  error naming the API's address); `Bridge` pipes stdio to Streamable HTTP.
- `internal/send` — one HTTP/1.1 exchange written and read by hand (header
  lines in order and case, the body as is, the answer never decompressed,
  no redirects), and the target `Policy` checked on the dialled address
  (the dialer's Control hook): link-local and metadata addresses always
  refused, `-replay-allow` parsed here.
- `internal/forward` — forwards of caught requests to an endpoint's
  receiver: 64 at once (5 s for a slot, then busy), 1 MiB of
  `-max-inflight` held for the answer, the answer passed back without
  framing and hop-by-hop lines, its first 64 KiB kept, failures by kind,
  the local ends of its open connections (the loop guard, `Own`), logs
  naming only the target's origin; `Stop`/`Wait` at shutdown (the
  catcher's `Stop` stops it).
- `internal/selfguard` — the loop rule of forwards: this process's listeners
  (as configured before they exist, as bound after), `CheckReceiver` /
  `CheckFile` at save (IP literals and localhost; the setup file's own
  receivers count; `-public-url` and `-admin-url` are this server too) and
  `Dialed` at send time (the address dialled, through
  `send.Options.Gate`; the error wraps `send.ErrLoop`, answered 508 kind
  `loop`). `HOOKWITNESS_TEST_RESOLVE=name=addr[,...]` is a test-only seam for
  forwards' name resolution, names under `.test` only, a warning at start (`cmd/hookwitness/testresolve.go`).
- `internal/replay` — replays of caught requests: refuses bodies not kept
  whole, four at once, bodies held against `-max-inflight` (the catcher's
  `Reserve`/`Release`), the timeout, the record (`store` `replays`, newest
  50 per request), logs naming only the target's origin; `Stop`/`Wait` at
  shutdown.
- `internal/web` — the UI (and its report dialog and download, `report.go`): templ components (`views.templ`, generated
  `views_templ.go` is committed), handlers, SSE feed, embedded `static/`
  (our `app.css`, `app.js`; vendored htmx, htmx-ext-sse and fonts under
  `static/vendor/<name>/` with `LICENSE` and `SOURCE`). Strict CSP: no
  inline scripts or styles, nothing from other origins. Answers only to IP
  addresses, localhost and `-admin-hosts` names (DNS rebinding; a valid
  token skips it); refuses cross-origin form posts. The theme (`theme.go`):
  the `hw_theme` cookie written into `<html data-theme>` by the server. The admin's gate
  (`access.go`: credentials, then the host check, then the rules per route)
  and the login, account and users pages (`users.go`, `access.templ`); the
  live feed checks its login at each heartbeat (`event: login`): a session
  by its cookie, a token by `StillValid`.
- `internal/version` — version and commit, set via `-ldflags` by `make build`;
  without them (`go install`) taken from the build info Go records.
- `internal/repoguard` — tests over the repository itself: no private network
  addresses or home-directory paths in tracked files (exempt a line with
  `guard:allow`, a file with `guard:allow-file` in its first line), and
  `THIRD-PARTY-NOTICES.md` matching the modules compiled in and the bundled
  assets (web vendor files and report fonts); the documentation: every page
  of `docs/` has its twin in `docs/uk/` (except `api.md`) with the same `sh`
  blocks, relative links and anchors resolve, every image is used.
- `scripts/dist` — `make dist`: cross-builds and packs the release archives
  reproducibly (fixed entry time from the commit, owner 0, sorted entries,
  no gzip name or time) and writes `SHA256SUMS`.
- `scripts/release` — `draft.sh`, the binaries job's step: the archives on
  the tag's draft Release (made when there is none, uploaded again to one
  draft), a published Release never changed, several Releases with the tag
  refused; tested against a fake `gh`.
- `scripts/hooks` — git hooks; `scripts/notices.sh` — notices generator;
  `scripts/dco.sh` — every commit of a range signed off by its author;
  `scripts/docker-smoke.sh` — the container scenario (README's `docker run`,
  health, persistence of data and sealed secrets, graceful stop, read-only);
  `scripts/api-smoke.sh` — the API scenario (the Basic-credentials recipe
  end to end) against a URL, a binary or an image.
- `docs/` — user documentation, one page per task (`docs/README.md` is the
  index), screenshots in `docs/images/` (WebP, from `make media`, and the
  README's `demo.gif`), the social preview in `docs/media/`; `docs/uk/`
  — the Ukrainian twins; `docs/api.md` — the API reference and recipes
  (English only); `skills/hookwitness/SKILL.md` — a Claude Code skill for
  testing webhook senders with hookwitness.
- `scripts/docscheck` — `make docs-check`: runs every `sh` block of the README
  and `docs/` (the binary on PATH as `hookwitness`) against a fresh server and checks the verdicts, statuses and
  outputs the text promises (`setup.sh` does through the API what a page
  says to click); `scripts/media/media.mjs` — `make media`: does through the
  API what each page's text does (same paths, values, requests) and shoots
  the documentation's screenshots over the Chrome DevTools Protocol (Node, no
  npm packages); records the README's demo GIF from a screencast, encoded by
  ffmpeg in a container pinned by digest. A shot that shows something else
  than its text is a bug.
- `Dockerfile`, `.dockerignore` — two-stage image: cross-compiling build
  stage through `make build`, distroless static nonroot final stage; the
  build context is an allowlist.
- `.github/workflows/ci.yml` — the sign-off of every PR commit
  (`scripts/dco.sh`), `make check`, `js-test`, `make docs-check`, then the amd64 image and its
  container and API smoke tests (job `image`, read-only) on every PR and push
  to `dev` or `main`; on a push to `dev` (`:edge`) or a release tag
  (`vX.Y.Z`, `vX.Y.Z-rc.N`; other tags start nothing) the job `publish`,
  the only one with write permissions, pushes the amd64+arm64 image to GHCR
  with SBOM and provenance attestations attached as referrers (not in the
  image index); a release candidate gets only its own tag. The job `dist`
  (read-only, every PR and push) runs `make dist` twice and compares the
  archives; on a release tag only, the job `binaries` (the only one with
  `contents: write`) attests the archives and puts them with `SHA256SUMS`
  on a draft Release of the tag (a prerelease for an rc), never changing a
  published one and refusing when several Releases carry the tag
  (`scripts/release/draft.sh`). Actions are
  pinned to commit SHAs; `.github/dependabot.yml` updates them, the Go modules
  and the base images weekly. `.github/ISSUE_TEMPLATE/` (bug, feature, no
  blank issues, security reported privately) and the PR template carry the
  issue-first rule and the sign-off.

## Commands

- `make build` — `bin/hookwitness`.
- `make check` — templ check, build, vet, gofmt check, staticcheck (a
  `go tool` dependency), `go test -race ./...`. Must pass before a merge.
- `make generate` — format the `.templ` files and regenerate `*_templ.go`
  (templ is a `go tool` dependency); commit both.
- `make notices` — regenerate `THIRD-PARTY-NOTICES.md` after a dependency
  or vendored-asset change; only permissive licenses are accepted.
- `make hooks` — enable the git hooks.
- `make dist` — the release archives in `dist/` (linux and darwin × amd64
  and arm64, `hookwitness_<version>_<os>_<arch>.tar.gz` with the binary,
  `LICENSE`, `THIRD-PARTY-NOTICES.md`, `README.md`) and `SHA256SUMS`;
  reproducible: run twice on one commit, the archives are byte-identical.
- `make image` — the container image `hookwitness:dev` (Docker); `make
  image-smoke` — the container scenario against it (Docker, curl, openssl).
- `make api-smoke` — the API scenario against a freshly built binary (curl,
  jq); `scripts/api-smoke.sh --image <image>` runs it against an image.
- `make docs-check` — every shell example of the documentation against a
  fresh build (curl, jq, openssl). Run it after changing a page or what a
  page describes.
- `make media` — regenerate `docs/images/` and `docs/media/` (Node 22+,
  Chrome, Docker for the GIF; `CHROME=` to choose the browser).

## Scope

- In the first release: the features above.
- Out of scope: Kafka / MQTT / gRPC, roles beyond user and admin
  (per-endpoint permissions, RBAC), SAML, a hosted cloud version.

## Stack

Go, sqlite, templ, HTMX, Server-Sent Events, Docker.

## Working rules

- Gitflow: `main` + `dev` + `feature/*` + `release/*` + `fix/*` + `hotfix/*`.
  No direct commits to `dev` or `main`; work reaches `dev` from a branch after
  review. `make hooks` enables the guards.
- Conventional Commits; English everywhere in the repository, except the
  Ukrainian documentation in `docs/uk/`.
- Build binaries into `bin/`, never at the repository root.
- Never commit secrets, real customer payloads, personal data, local machine
  paths or private network addresses — not in code, tests, fixtures, docs or
  commit messages. Test data is synthetic.
- Every dependency's license must be compatible with Apache-2.0 and
  recorded (`make notices`); vendored assets ship with their license text
  beside them.
- No test, script or make target may depend on files outside the
  repository: a clean clone must pass `make check`.
- Documentation changes in the same change as the code it describes: the
  page in `docs/` and its twin in `docs/uk/` (translated in the same change;
  the shell blocks stay identical), and `make docs-check` passes.
- Releases: a `release/X.Y` branch from `dev` (the docs' image tag moves to
  `:X.Y` there, never on `dev` before the image exists; `CHANGELOG.md` gets
  the version's entry, curated from `feat`/`fix`/`perf` commits), a
  `vX.Y.Z-rc.N` tag checked first, then the merge into `main`, the tag
  `vX.Y.Z` on it, and the merge back into `dev`. Each tag's CI leaves a draft
  Release; before publishing it (`gh release edit <tag> --draft=false
  --notes-file …`, an rc as a prerelease) check its assets: four archives
  and `SHA256SUMS`, `sha256sum -c SHA256SUMS` passes, `gh attestation verify
  <archive> --owner petroladkin` passes, and the linux/amd64 and
  darwin/arm64 binaries' `version` print the tag. A fix to a release is a
  `hotfix/*` branch from `main`, released as the next patch. A pushed tag is
  never moved or deleted: fix forward.
- Tests that measure wall-clock time assert only what runner load cannot
  fake: never early, and ended well before the alternative (a delay applied
  twice, a hold past its cap); exact durations go through the catcher's timer
  seam (`Handler.after`). Wait for a recorded outcome by polling, not by a
  fixed sleep.
- The pool's connection pragmas (`store.dsn`) must not write: each new
  connection runs them, and one that needs the write lock makes reads wait
  for writes (under steady writes they failed with `SQLITE_BUSY` and caught
  requests were answered 500). A one-time setting of a new file goes in
  `initFile`; `TestNewConnectionReadsDuringWrite` guards it.
