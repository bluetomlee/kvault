# kvault

A secret service for AI agents. An agent can **use** a secret but can never **read** it.

A classic vault hands the plaintext to whoever authenticates. Once an agent holds the plaintext, a prompt injection can make it print the key or send it anywhere. kvault has no "read secret" operation at all. The agent holds only its own `kva_` token; kvault injects the real credential into the outbound request (or signs the request with it), only towards the hosts that credential is bound to.

The guarantee is the host binding: a secret never leaves for a host it is not bound to. Scrubbing the secret from responses is a second layer on top, not the boundary (see the limits at the end).

> **Status: experimental.** kvault has only been reviewed by AI agents, never by a professional auditor. Pilot it with secrets you could afford to rotate, and read [Not built yet](#not-built-yet) and [What this does not protect against](#what-this-does-not-protect-against) first.

## Features

- **No way to read a secret back.** Not through the API, the proxy or the CLI.
- **Host binding.** Each secret goes only to the hosts it is bound to, over verified TLS.
- **Works with existing clients**, as an HTTPS proxy or as a base-URL gateway.
- **Many kinds of credential:** headers, query parameters, OAuth, dynamically minted tokens, AWS SigV4 and STS, HMAC and exchange-style signatures, web-session cookies, or a value fetched from another secret manager.
- **Policy:** rules on method, path and parameters, rate limits, quotas, source addresses, expiry, and human approval.
- **Short-lived session tokens**, so each task can have its own.
- **Tamper-evident audit log**, and scrubbing of secrets from responses.
- **Optional team mode:** OIDC login, security-key approvals, workload identity for CI and Kubernetes jobs, decoys and automatic freezing.

## Architecture

```
agent (kva_ token) --> front: parses requests --> keeper: authenticate, check policy, --> bound upstream
                                                  decrypt, inject or sign, audit
agent <------------------------------------------ scrubbed response <-------------------- response
```

`kvault serve` runs both halves in one process. `kvault keeper` and `kvault front` run them as two, so the part that parses untrusted input holds no key (see [Split deployment](#split-deployment)). Secrets are encrypted with AES-256-GCM in a local `store.json`; each secret's hosts and rules are authenticated along with it, so editing the file to rebind a secret makes it unusable.

| Files | What they do |
|---|---|
| `main.go`, `cli_team.go` | Command line |
| `front.go`, `keeper.go`, `ca.go` | Listener, front/keeper protocol, TLS interception CA |
| `core.go`, `policy.go`, `redact.go` | Request pipeline, rules and limits, response scrubbing |
| `store.go`, `keys.go`, `audit.go` | Encrypted store, master key, audit chain |
| `creds.go`, `sign.go`, `jar.go`, `workload.go` | OAuth and dynamic credentials, request signing, cookie sessions and approval windows, workload identity and STS |
| `session.go`, `human.go`, `oidc.go`, `webauthn.go`, `cbor.go`, `approval.go`, `api.go` | Session tokens, people, security keys, approvals, HTTP API and approval page |

More documentation (in Chinese):

- [`docs/architecture.html`](docs/architecture.html): design, threat comparison and test history, with diagrams
- [`docs/service-integration.md`](docs/service-integration.md): putting kvault in front of existing services, with a Kubernetes example
- [`docs/legacy-access.html`](docs/legacy-access.html): moving secrets out of a database table or configuration system
- [`docs/fingerprint-lock.html`](docs/fingerprint-lock.html): protecting the master key with the Mac's Secure Enclave (a design note, not tested)

## Build, test, install

Go 1.24 or later, on macOS or Linux (it does not build on Windows). Standard library only, no other dependencies.

```sh
go build -o bin/kvault .     # build from a checkout
go test ./...                # takes several minutes; add -race for the race detector
go install .                 # or: install into $(go env GOPATH)/bin
```

One test runs the approval page's script and is skipped when `node` is not installed. A test that writes to the macOS keychain runs only with `KVAULT_TEST_KEYCHAIN=1`.

What it defends against and where it stops: `THREAT_MODEL.md`. `./build.sh verify` checks that the same source gives the same binary, byte for byte; `./build.sh all` writes binaries and checksums to `dist/`.

## Configuration

Behaviour is set with command-line flags. A few things come from the environment; [`.env.example`](.env.example) lists them. kvault does not load `.env` files itself.

| Variable | Meaning |
|---|---|
| `KVAULT_HOME` | Data directory, `~/.kvault` by default |
| `KVAULT_KEY_SOURCE` | Pins the master key source: `file`, `keychain`, `command` or `env` |
| `KVAULT_KEY_COMMAND` | Shell command that prints the master key |
| `KVAULT_MASTER_KEY` | The master key itself, 32 bytes in base64. Wins over every other source |
| `KVAULT_TOKEN` | Agent token used by `kvault env` when `--token` is not given |

## The short way

For one person on one machine, four commands:

```sh
kvault init
kvault import .env                 # moves the keys it recognises into kvault, leaves stand-ins in the file
kvault serve &
kvault run --sandbox -- claude     # or any other command
```

`kvault import` knows the usual services (`kvault presets` lists them): for each key it finds, it stores the value bound to that service's host and header, and rewrites the line with a stand-in that is shaped like a key and worth nothing. Variables it does not recognise are left as they are and named, so you can store them by hand. Add ready-made rules with `--profile github=readonly`. Nothing is backed up: a backup would be the plaintext again. If the file was ever committed or copied, the old values are still out there and should be changed.

`kvault run` asks the kvault on this machine for a session that lasts as long as the command, points the command's proxy settings and CA bundle at kvault, and revokes the session when the command exits. If `kvault run` itself is killed, the session ends when its connection to kvault drops (with a kvault on this machine; a session from a team login lasts until its expiry). No agent token has to be created or kept.

`--sandbox` (macOS) closes the two ways round a credential proxy. The command

- can open network connections to kvault and nowhere else;
- cannot read where credentials are kept: kvault's own directory, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.config/gcloud`, `~/.netrc`, `~/.npmrc`, the keychains, browser profiles, shell history and the like;
- can write only below the directory it was started in and in the temporary directories, and not to `.git/hooks`, `.git/config` or `.gitmodules`;
- starts without the environment variables that are named or shaped like credentials (the names are printed).

Loosen it where a tool needs it: `--write DIR`, `--show PATH`, `--hide PATH`, `--port N` (a local port it may connect to), `--allow-listen`, `--allow-keychain`, `--keep-env NAME`, `--read-only`. It is built on `sandbox-exec`: a deny-list enforced by the operating system, not a virtual machine. Without `--sandbox`, a program running as you can read kvault's key file and every other credential on the machine, and kvault then protects only what exists nowhere else. On Linux there is no `--sandbox` yet: run the command in a container whose only route out is kvault.

A new installation refuses requests in which an agent sends something shaped like a credential (`kvault settings scan block|report|off`): a key pasted into a prompt, read from a file, or one kvault itself stores. The request is refused before the credential leaves, and the audit log says what kind it was and where, never the value. It recognises credentials as they are normally written; one that has been encoded or split first is not found.

## Presets

```sh
kvault presets
kvault secret set gh --preset github --profile safe-write
```

A preset sets the host and header for a well-known service. A profile is a ready-made set of rules: `readonly` where it makes sense; for GitHub also `safe-write`, which allows everyday work and puts deletions and anything under settings, keys, hooks, secrets and collaborators in front of a person. Read a profile's rules with `kvault secret rules NAME` before relying on it.

`--capture` is for services that issue credentials through their API. A credential found in a response is replaced by a label before the agent sees it and kept as `captured/...`; `kvault secret adopt captured/NAME --as NAME --header Authorization --format 'Bearer {}'` (or `--kind sigv4` for an AWS key pair) makes it a secret like any other. Responses through such a secret are held back by up to 16 KB while they are examined.

## Quick start

```sh
kvault init                                   # or: --key keychain | --key command

# a static key, injected as a header, bound to one host
kvault secret set github --host api.github.com --header Authorization --format 'Bearer {}'
# (type or pipe the value on stdin; it is never echoed and can never be printed back)

kvault agent add coder --allow github --ttl 24h --rate 60/m     # prints the kva_ token once
kvault serve
```

Give the agent its token and nothing else. Two ways to route its traffic:

**HTTPS proxy** — works with any tool that honours `HTTPS_PROXY`:

```sh
eval "$(kvault env --token kva_...)"
curl https://api.github.com/user        # kvault adds the real Authorization header
```

kvault terminates TLS with its own CA for hosts that have a bound secret. Every other host is refused unless you start it with `--passthrough`, which tunnels them untouched; even then loopback and private addresses stay off limits unless you add `--allow-private`.

WebSocket upgrades work for secrets created with `--allow-websocket`: the credential is injected into the handshake and the connection is then passed through. It is opt-in because nothing is scrubbed after the handshake. An upgraded connection is cut within a second of its agent being revoked, and after ten idle minutes.

Because kvault decides by destination host, the calling service needs no code change: point `HTTPS_PROXY` at kvault, trust its CA, and replace the real keys in the service's config with any placeholder. Unset the two variables and put the keys back to switch it off.

**Gateway** — for SDKs that take a base URL. The agent token goes where the API key normally would:

```sh
ANTHROPIC_BASE_URL=http://127.0.0.1:7979/gw/api.anthropic.com
ANTHROPIC_API_KEY=kva_...
```

A secret without `--header` is used through an explicit placeholder in any request header: `X-Api-Key: {{kvault:name}}`.

## Agent tokens

A `kva_` token is itself a credential: whoever holds it can do what the agent can. Three things keep a stolen one from being worth much.

**It expires.** `kvault agent add` issues a 24-hour token unless you pass `--ttl`. A token that never expires has to be asked for with `--no-expiry`.

**It can be tied to where it is used.** `--source 10.42.0.0/16` (addresses or CIDR blocks, comma-separated) makes the token useless from anywhere else.

**A service can hand each task its own.** An agent created with `--can-mint` may issue session tokens: minutes long, limited to a subset of its own secrets, optionally bound to one address, revocable when the task ends.

```sh
kvault agent add worker --allow github,resend --can-mint --source 10.42.0.0/16

curl -X POST http://127.0.0.1:7979/v1/sessions -H "Authorization: Bearer $PARENT" \
     -d '{"ttl_seconds":300,"allow":["github"],"sources":["10.42.3.7"],"label":"turn-812"}'
# -> {"id":"...","token":"kva_...","expires_at":"..."}

curl -X DELETE http://127.0.0.1:7979/v1/sessions/<id> -H "Authorization: Bearer $PARENT"
```

A session can never do more than its parent, counts against its parent's rate limit, cannot mint sessions itself, and stops working the moment its parent is removed. Sessions are kept in memory, so restarting kvault ends them all. The default lifetime is 10 minutes and the maximum is 24 hours; a session never outlives whoever minted it (a person's login lasts 12 hours) and can only be used from addresses its minter is allowed at. In the audit log a session appears as `parent/label`.

## Policy

| What | How |
|---|---|
| Which hosts a secret may go to | `--host api.x.com`, `--host '*.x.com'`, `--host x.com:8443` |
| Which agents may use it | `kvault agent add NAME --allow a,b` |
| Which requests | `--rule 'GET,HEAD /repos/* allow' --rule 'DELETE * approve' --rule '* * deny'` |
| How often | `--rate 60/m` on the agent |
| For how long | `--ttl` on the agent (24h by default); `kvault agent rm` revokes at once |
| From where | `--source CIDR` on the agent |

Rules are checked in order, first match wins, and a secret that has rules denies whatever matches none. Write them as allow-lists. When rules apply, paths with dot segments, doubled slashes, encoded separators or `;` parameters are refused outright, and method-override headers are dropped. Path matching is case-sensitive.

A rule with action `approve` holds the request until an operator decides:

```sh
kvault approvals
kvault approve 9910f448      # the first characters of the ID are enough; or: kvault deny 9910f448
```

No answer within `--approval-timeout` means denied. The prompt shows the method, host, path, query string and body size; it does not show the body.

## Short-lived credentials

**OAuth** — kvault keeps the client secret and refresh token, and injects a fresh access token:

```sh
echo '{"token_url":"https://oauth2.googleapis.com/token","client_id":"...","client_secret":"...","refresh_token":"..."}' \
  | kvault secret set gcal --kind oauth --host www.googleapis.com
```

Without `refresh_token` it uses the client-credentials grant. A rotated refresh token is re-encrypted and saved.

**Dynamic** — kvault mints a credential per agent and revokes it when the lease ends or kvault shuts down:

```sh
echo '{"mint":{"url":"https://api.x.com/tokens","headers":{"Authorization":"Bearer BOOTSTRAP"}},
       "token_field":"data.token","ttl_seconds":300,
       "revoke":{"method":"DELETE","url":"https://api.x.com/tokens/{token}"}}' \
  | kvault secret set x --kind dynamic --host api.x.com
```

## Request signing

Some services never send the key; they sign with it. kvault does the signing, so the service can keep signing with a dummy key and kvault replaces the result.

**AWS SigV4** (Bedrock and other AWS APIs):

```sh
echo '{"access_key_id":"AKIA...","secret_access_key":"...","region":"us-east-1","service":"bedrock"}' \
  | kvault secret set bedrock --kind sigv4 --host bedrock-runtime.us-east-1.amazonaws.com
```

The request body is buffered to hash it: 32 MB at most. Only two bodies over 1 MB, and 32 between 64 KB and 1 MB, are held at a time, so large uploads queue. (Bodies over 1 MB are only ever buffered for SigV4 and HMAC signing. A body read so that `where` rules or an approver can see it is 1 MB at most, must arrive within 30 seconds, and takes one of the same 32 slots when it is over 64 KB.) Every `x-amz-*` header the caller sends is covered by the signature, and `X-Amz-Target` is shown in approval prompts and the audit log (rules match on method and path only). The tests compare the output with signatures produced by aws-sdk-go-v2.

**HMAC** over a template built from the request:

```sh
echo '{"key":"...","sign_header":"x-signature",
       "payload":"{header:User-Agent}:{header:session-id}:{header:x-timestamp}"}' \
  | kvault secret set partner --kind hmac --host api.example.com --header Authorization --format 'Bearer {}'
```

`{method}`, `{path}`, `{query}` and `{header:Name}` are available. `{path}` does not include the query string; add `{query}` if the upstream expects it to be covered. Fields must be separated by some character, and a signed header whose value contains that character is refused. `encoding` is `hex` (default) or `base64`. With `--header` the key itself is also injected there.

## Where the master key lives

`kvault init --key ...`

| Source | Notes |
|---|---|
| `file` | `master.key` next to the data. Simple, weakest: same disk as the ciphertext. |
| `keychain` | macOS login keychain. |
| `command` | Output of the shell command in `$KVAULT_KEY_COMMAND`, e.g. a cloud KMS decrypt call. Nothing is written to disk. The command is read from the environment, never from the data directory. Setting that variable, or `KVAULT_KEY_SOURCE`, overrides whatever `config.json` in the data directory says, so nobody who can write that directory can switch kvault to a key of their own. |
| `env` | `$KVAULT_MASTER_KEY` only. |

## Split deployment

```sh
kvault keeper            # holds the master key; unix socket only
kvault front             # agent-facing listener; holds no key and sees no plaintext
```

The front parses untrusted input. The keeper re-checks every request itself, so a compromised front can only ask for requests the policy would have allowed.

This is only a real boundary if the operating system separates the two: run them as different users, give the front its own `--ca-dir`, and let it reach the keeper through `--socket-mode 660` and a shared group. Run as the same user in the same directory, the split protects against parsing bugs but not against a front that can read the keeper's files. The front also sees every agent token that passes through it.

When the listener is reachable from another machine or pod, add `--tls-name <host>` so agent tokens are not sent in the clear. Then use `kvault env --tls` so clients reach the proxy over https.

The front needs `ca.crt` and `ca.key` in its `--ca-dir`: copy both from where `kvault init` made them, so that the certificate clients trust is the one the front signs with. A directory with only one of the two is refused.

## Audit

Every use and every refusal of an identified caller is appended to `audit.log` with the agent, host, path, secret names and outcome — never a value. A forwarded request has two entries: the decision, written before anything leaves kvault, and the result. If the decision cannot be written, the request is not sent. Refusals of callers with no valid token are written too, up to 600 a minute; beyond that they are counted and the count is recorded with the next one, so the log cannot be filled from outside. A request so malformed that the front cannot tell what it is for is answered 400 and not logged. Entries are chained with an HMAC keyed from the master key:

```sh
kvault audit verify
```

Edits, deletions and reordering are detected. If the process dies or the disk fills while an entry is being written, the next start moves the partly written last line to `audit.log.torn-<timestamp>` and carries on from the last complete entry. If the log file is deleted or replaced while kvault runs, kvault stops serving rather than write into nothing.

What the chain cannot show on its own is lines cut from the end, or the whole file being removed: keep a copy of the printed head somewhere the kvault user cannot write and compare.

## More ways to supply a credential

| `--kind` / flag | Use it for |
|---|---|
| `--query-param api_key` | APIs that take their key in the URL instead of a header |
| `--kind sigquery` | Exchange-style APIs: key in a header, HMAC (or Ed25519 / RSA) signature over query and body appended as `signature=`. kvault sets the timestamp itself. Checked against Binance's documented example in the tests |
| `--kind sts` | AWS without a long-lived key signing anything: kvault assumes a role under the name of the agent (for a session: of whoever minted it, a person or a service) and signs with the temporary credentials, so AWS's own logs name who it was |
| `--kind cookies` | A logged-in web session. kvault sends the cookies and keeps them current when the site rotates one; the agent never sees `Set-Cookie`. Only cookies already in the session are updated: new names, deletions (a logout), and values the agent itself supplied are ignored, so a session the site really ended has to be stored again by the operator. One such secret per host per agent. Cookie values shorter than 4 characters are not treated as secret |
| `--from-command` | The secret lives in another system (an existing secret manager). Standard input is the shell command that fetches it; kvault stores no copy and caches the result for a minute |

```sh
# a logged-in session: the value is a Cookie header, one line
echo 'sid=...; csrftoken=...' | kvault secret set jira-session --kind cookies --host jira.example.com

# AWS through a role: the base identity only needs permission to assume it
echo '{"access_key_id":"AKIA...","secret_access_key":"...","region":"us-east-1","service":"ec2",
       "role_arn":"arn:aws:iam::123456789012:role/qa-devops"}' \
  | kvault secret set aws/qa --kind sts --host ec2.us-east-1.amazonaws.com

echo '{"api_key":"...","secret":"..."}' | kvault secret set trading/spot --kind sigquery --host api.exchange.com \
  --rule 'GET /api/v3/account allow' \
  --rule 'POST /api/v3/order allow where symbol in BTCUSDT,ETHUSDT and quantity <= 0.5 and side in BUY,SELL and type in LIMIT,MARKET and price any and timeInForce any' \
  --quota 500/d

echo 'vault kv get -field=token secret/ci/github' | kvault secret set github --from-command --host api.github.com --header Authorization --format 'Bearer {}'
```

Rules can test request parameters with `where`: `in`, `=`, `!=`, `<`, `<=`, `>`, `>=`, joined by `and`. **A rule with `where` describes the whole request:** a parameter the rule does not name makes the rule not apply, so an agent cannot add `quoteOrderQty=1000000` next to a capped `quantity`. Write `name any` for a parameter that may be present with any value. (The two parameters a `sigquery` secret signs with, `timestamp` and `signature` unless the secret names others, are kvault's own and need not be named.) A request with more than one `Content-Type` header is refused, and so is a JSON body with anything after the closing brace. JSON bodies must be flat: one with nested objects or lists is refused, as are parameter names with brackets or spaces. Parameters come from the query string, a form body or the top-level fields of a JSON body. A parameter that is missing or appears twice never matches, and numbers must be plain decimals. Requests to a secret whose rules use `where`, and requests signed with `sigquery`, are limited to a 1 MB body. `--quota 500/d` caps how often one agent may use a secret.

## Team mode

Everything in this section is optional. Until you configure an identity provider, kvault stays the single-user tool described above.

```sh
kvault settings origin https://kvault.example.com
kvault settings oidc --issuer https://sso.example.com --client-id kvault --claim department
kvault settings role approver --members sec-approvers
kvault settings grant department:infra --allow 'infra/*'
kvault settings notify https://chat.example.com/hooks/kvault
```

A role or grant key is either a person or a group, never both: a key shaped like an e-mail address is compared only with the e-mail the provider has verified, and anything else only with groups. Group names from the provider that contain `:` or `@` are ignored, so nobody can name a group after an administrator's address or after a claim-derived group such as `department:infra`. The provider must send `email` with `email_verified: true`; for one that never sends `email_verified`, add `--trust-email`.

**Who you are decides what you can reach.** People sign in through the identity provider (any OIDC provider). Their groups, and any claim named with `--claim`, become group names such as `department:infra`. A grant maps a group to secret names or prefixes; secrets are namespaced with `/`. Nothing is reachable without a grant, and an agent can only ever get a subset of what its owner has.

**A login is a weak signal.** A stolen SSO session can sign in again and again, so a login alone only reaches secrets with no tier. Everything else needs a security key (a YubiKey or any WebAuthn authenticator) registered with kvault itself:

| `--tier` | What it takes |
|---|---|
| (none) | A login |
| `medium` | The owner touches their key to hand the secret to an agent, for at most an hour. A service or job has no owner to touch a key, so for those `medium` works like `high` |
| `high` | Every request is approved with a touch, by the owner or an approver |
| `critical` | Every request is approved by two different people. Needs an identity provider: a single-user installation has only one operator and can never satisfy it |

Tiers and grants are checked on every request, not only when a session is created: take a grant away, or raise a secret's tier, and sessions that already exist lose it at once. (A touch covers the secrets that had a tier when it was made; one given a tier afterwards needs a new session and a new touch.) Signing out ends every session that login minted. (Group membership itself is read at login and lasts until that login expires.)

If a secret's tier is raised, or the request would now use a different set of secrets, while it waits for approval, the approval is void and the agent has to send the request again. Denying someone else's item takes a touch too; turning down your own does not.

The touch signs a challenge derived from exactly what is shown: agent, method, host, path, query, body hash, secrets. A request whose path or query is longer than 512 bytes, or whose body is over 1 MB, cannot be put up for approval and is refused. It cannot be replayed or moved to another request. The same six-digit code appears on the approval page (`/app`) and in the webhook notification, so a person can check that the two describe the same thing.

**A new key needs someone else.** Registering a key does not activate it: someone with the approver or admin role must vouch for it with their own key, or the operator with `kvault approve` on the kvault host. Once an identity provider is configured, that is the only thing `kvault approve` can do; requests are approved with security keys. A stolen login cannot bind an attacker's key to an account. One key per person; `kvault passkey rm` to replace.

```sh
kvault login --server https://kvault.example.com
kvault run --allow infra/deploy -- ./deploy.sh      # session token for this command only
```

**Unattended jobs** have no one to touch a key. They trade the identity token their platform issues (a Kubernetes service-account token, a CI job token) for a session:

```sh
kvault settings workload deploy --issuer https://k8s.example.com --audience kvault \
  --match sub=system:serviceaccount:ci:deployer --allow infra/deploy-key --source 10.42.0.0/16
# --match compares exactly; for a list-valued claim one element must equal the value
# in the job:  POST /v1/workload/session  Authorization: Bearer <platform token>  {"workload":"deploy"}
```

For a request that needs one approval (a `high` secret, or a rule with `approve`), an approver can approve in advance, for at most 240 minutes and 1000 requests, naming one agent and its secrets exactly (no patterns). The window ends early if that approver is frozen or stops being an approver: `POST /v1/windows {"agent":"workload:deploy","secrets":["infra/deploy-key"],"minutes":30,"uses":5}`, confirmed with a touch. `critical` secrets cannot be pre-approved.

**When something looks wrong.**

```sh
kvault freeze user:alice@example.com        # or an agent name, or workload:NAME; takes effect on the next request
kvault secret set infra/old-root --decoy --host internal.example.com    # a trap
kvault decoy seed                            # plant believable fake credentials as bait
kvault settings egress on                    # alert when an agent is refused a host with no secret
kvault settings anomaly --denials 50 --secrets 20
kvault serve --audit-forward https://siem.example.com/ingest
```

Using a decoy freezes the caller and raises an alert. For a person's agent that means the person, since their machine is what is suspect; for a session minted by a service or a job it means that one session, so one bad task cannot stop the others; it only springs for callers whose grant covers it, so grant it as widely as the real secrets around it. Every refusal with a 4xx status counts towards `--denials` except rate-limit refusals (429). A freeze takes effect in the running process at once, even if the store cannot be written at that moment, and is written down as soon as it can be. The anomaly thresholds freeze an identity that is refused too often or reaches for too many different secrets within ten minutes.

**Decoy seeding and egress alerts** are for the case where an agent has already taken over a machine and is driven from somewhere else — reading what it finds, reaching for what it can, sending results home. `kvault decoy seed` plants believable but fake credentials (an AWS key, a GitHub token, an `sk-` key) in a `.env` file, and stores each as a decoy. The real credentials are in kvault and never on disk; the planted ones are worthless to read and, the moment one is used in a request, the caller is frozen and the webhooks are told. The value is watched by the outbound scan, so keep `kvault settings scan` on; copy the planted lines wherever an intruder would rummage (a shell profile, CI variables, `~/.aws`). A patient agent that keeps probing is more likely to trip a planted value the longer it runs, which is why this helps most against a foothold that never leaves. `kvault settings egress on` tells the webhooks each time an agent is refused a host that no secret is bound to: under `kvault run --sandbox` kvault is the only way out, so a host a command keeps reaching for is what a call home looks like. It is throttled to one alert per agent and host every ten minutes. Neither reaches onto an attacker's machine; both run on yours.

Removing a workload, or narrowing what it may use, ends the sessions it already handed out. Turning the identity provider off (`kvault settings oidc --off`) stops new logins; sessions people already minted run until they expire, an hour at most for tiered secrets. To cut them off at once, freeze the people.

An approval window ends with the login it was opened under: when the approver signs out, when that login expires, or when the identity provider is turned off. It also belongs to the agent that existed when it was opened: remove the agent and create another with the same name, and the window does not carry over. An approval counts only while the person who gave it may still approve: if one of two approvers is frozen or loses the role before the second agrees, the request is refused.

A login is tied to the address it was made from; a token copied to another machine is refused. Where people's addresses change under them (a VPN that reconnects, a proxy pool), turn that off with `kvault settings oidc ... --roaming`, and know that a stolen `client.json` is then usable from anywhere for up to 12 hours.

kvault fetches the provider's signing keys and calls its token endpoint itself. The provider's metadata may place those on another host, but not on an internal address of another host: an in-house provider should serve them from the issuer's own host. Notification webhooks and the audit collector are never followed through a redirect.

## What malware on a machine still gets

kvault is designed for the case where malware runs as an engineer who has access to a secret manager, and can read everything that engineer can. With kvault it finds no secret to read. It still gets these, and they should be known:

- **On a person's machine, their login token** (`client.json`, readable by any program running as them, valid up to 12 hours): the use of every secret of theirs that has no tier, for as long as the token lasts. A login only works from the address it was made at (unless `--roaming` is on), so a copy carried elsewhere is refused, but malware on the machine itself can use it; the list of pending items they may see; the ability to turn down their own agents' requests. It can also ask for a touch in the person's name, hoping they take its item for their own: `kvault run` prints a reference and the page shows it on the matching item, so touch only for the reference your own terminal printed. It cannot approve anything, hand out tiered secrets, or bind a key without someone else. Give secrets that matter a tier.
- **A session token it finds** in another process's environment or command line: use of that session until it expires or is revoked. `kvault run` ties the session to the machine's address by default.
- **Use, not possession.** Through a token it holds it can make requests the rules allow. It cannot take the credential elsewhere.
- **On the kvault host, as the operator's user:** it can talk to the admin socket (in single-user mode that approves requests) and to the keeper socket. Run keeper and front as separate users, and do not keep the master key in the environment of a shell: prefer `--key command` with a KMS, and pin it with `KVAULT_KEY_SOURCE=command`.
- **The command line resolves `stty`, `sh`, `open` and `security` in the system directories only**, not along `$PATH`, and passes neither `KVAULT_MASTER_KEY` nor `KVAULT_KEY_COMMAND` to programs it starts. A `--from-command` whose text contains a secret will show it in the process list while it runs: have the command read it from somewhere instead.

## Not built yet

Said plainly, so nobody assumes otherwise:

- **More than one replica.** Sessions, approvals, windows, rate limits and quotas live in one process's memory; the policy store is a local file. A PostgreSQL-backed store was planned and is not written.
- **A browser extension and local helper** for approvals, and checking a YubiKey's serial number against an issue list. Approvals work today through the web page; enrolment is protected by vouching instead of a serial check.
- **An administration API.** Secrets, grants and roles are managed with the CLI on the kvault host. There is no two-person rule for those changes.
- **Automatic rotation** of a secret right after it is stored.
- **A native KMS client.** Use `--key command` with your KMS's CLI.
- **A sandbox on Linux.** `kvault run --sandbox` is macOS only.
- **Signed releases.** `build.sh` makes reproducible binaries and checksums; nobody signs them.
- **Review by people.** Every review so far was done by AI agents: five acceptance rounds and twenty-one adversarial ones. The twentieth, a fresh read of the whole code, still found two serious bugs that nineteen earlier rounds had missed. Take that as the measure of what such reviews are worth: use kvault for a pilot with secrets you could afford to rotate, and have a professional audit and penetration test done before it guards anything that matters.
- **Bounded bookkeeping in a few places.** The list of frozen identities grows by one entry per freeze and is never trimmed; a minted credential whose lease is being renewed at the very moment a response passes is not scrubbed from that one response.

## What this does not protect against

- **A compromised host.** Whoever can read the kvault (keeper) process memory or the master key gets the plaintext. The keychain/KMS sources and the keeper/front split narrow this; a TEE would narrow it further and is not implemented.
- **Abuse within the grant.** An agent cannot steal a key but can still send harmful requests the rules allow. Use rules, approvals and rate limits.
- **A stolen agent token, while it lasts.** Until it expires or is revoked, and from any address it is allowed at, it works for whoever holds it. Keep lifetimes short, bind sources, and prefer per-task session tokens. Source binding trusts the peer address the listener sees: behind a NAT or a shared proxy, every client looks the same.
- **An upstream that works to leak.** Responses are searched twice: as written, and decoded escape by escape (JSON `\u002B`, HTML `&#43;` and `&amp;`, percent-encoding including text encoded twice, backslash escapes), for each secret and its base64, hex, UTF-16 and reversed forms, in bodies and headers. Where text can be read two ways (is `%41` an escaped `A`, or a `%` in front of a secret that starts `41`?) both readings are followed, up to 16 at a time. That is meant to cover what ordinary serializers and template engines do to a string; it was tested against 80,000 generated cases, not proved, and it remains defence in depth. The control is that a secret only goes to hosts it is bound to. A stream that pauses exactly on the first characters of a secret is held until the next bytes arrive; partial (`Range`) responses and encodings kvault cannot read are refused. An upstream that deliberately transforms the credential some other way before echoing it is not caught, and nothing is scrubbed from a WebSocket after the handshake. Bind secrets only to hosts you trust with them.
- **Confirming a guess.** Anything in a response that equals a secret is replaced, including text the agent itself sent and the upstream echoed. An agent could use that to test whether a string it already suspects is the secret. Harmless for long random keys; do not put short or guessable values in kvault and expect them to stay unknown.
- **Where kvault itself sends credentials.** `--host` limits where an agent's request can carry a secret. The endpoints kvault calls on its own to obtain credentials (`token_url`, a dynamic secret's `mint` and `revoke` URLs, `sts_endpoint`) are whatever the administrator wrote into the secret, and receive the client secret, refresh token or base key. Check them when you create the secret.
- **Rolling the store back.** Someone who can write the data directory can put back an older `store.json` that still verifies, restoring a revoked agent. Protect the directory.
- **What cannot be proxied.** Secrets carried in request bodies, clients that pin certificates or fingerprint TLS (uTLS), and secrets used inside a process (database passwords, signing keys for your own tokens).
