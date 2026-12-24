# kvault threat model

What kvault is for, who it defends against, what it relies on, and where it stops. Read this before deciding what to put behind it.

## What is being protected

Credentials for remote services: API keys, tokens, signing keys, login sessions. The aim is that a program which needs to *use* one never *holds* it, so that taking over the program does not hand over the credential.

## Who the attacker is

| Attacker | Example | In scope |
|---|---|---|
| A hijacked agent | A prompt injection makes a coding agent run commands of the attacker's choice | Yes: the main case |
| Malicious code run by the agent | A poisoned package or tool, running as the same user | Yes, with `--sandbox`. Without it, only partly (see below) |
| A careless agent or person | A key pasted into a chat or written into a request | Yes: outbound scanning |
| A hostile or careless upstream | An API that echoes credentials back, or returns newly issued ones | Partly: response scrubbing and capture are defence in depth |
| Someone with a stolen agent token | A token read from a process list or a log | Partly: short lifetimes, address binding, revocation |
| Someone on the kvault host as the operator's user, or as root | | No |
| The operating system or hardware | | No |

## What kvault relies on

1. **The host it runs on.** Whoever can read kvault's memory or its master key has every secret it can open.
2. **The agent's only way out being kvault.** A credential proxy governs the traffic that goes through it. A program that can open its own connections, or read credentials already on disk, is not governed. `kvault run --sandbox` enforces this on macOS; elsewhere it has to be arranged from outside (a container or VM whose only route is kvault).
3. **TLS interception with its own CA.** The agent trusts kvault's CA for the hosts that have a secret bound. kvault therefore sees those requests and responses in full, and is as trusted as those services' own TLS.
4. **The upstream.** A secret is sent to the hosts it is bound to. What those hosts do with it is theirs to decide.
5. **The operator's choices.** Which hosts a secret is bound to, which rules it has, who is granted it.

## The guarantees, strongest first

1. **Host binding.** A secret leaves only towards a host it is bound to. This is the boundary; everything else is layered on it.
2. **No read path.** No command, API or log prints a stored secret.
3. **Rules, quotas, approvals.** A request that the rules deny is not sent. One that needs approval waits for a person, and what was approved is what is sent.
4. **Audit.** Every decision is written to an append-only, hash-chained log before it takes effect; if the log cannot be written, nothing happens.
5. **Sandbox** (macOS, opt-in). The command cannot reach the network except through kvault, cannot read where credentials are kept, and cannot write outside its working directory and the temporary directories.
6. **Outbound scanning** (on for new installations). A request in which the agent sends something shaped like a credential, or a value kvault keeps, is refused or reported.
7. **Response scrubbing and capture.** Secrets echoed by an upstream, and credentials it issues, are taken out before the agent sees them.
8. **Decoys and egress alerts** (opt-in). Fake credentials planted where an intruder would look freeze the caller the moment one is used; an alert fires when a sandboxed command is refused a host no secret is bound to. These do not prevent, they detect: they turn a quiet foothold into a noticed one, and the longer an agent probes, the likelier it trips.

Items 5 to 8 work by recognising things: paths, shapes, values. They stop accidents and unsophisticated theft, and raise the odds that a patient intruder is caught. They are not proofs, and an attacker who knows them can work around them in the ways listed next.

## What an attacker can still do

**A hijacked agent, sandboxed:**
- Make any request the rules allow, at the rate the limits allow. kvault prevents taking the key, not misusing it. This is the largest remaining risk, and rules, quotas and approvals are the tools against it.
- Read and change everything in its working directory, and read most of the rest of the home directory that is not on the hidden list.
- Send data it can read to any host that has a secret bound (as the body of an allowed request), encoded if need be to pass the scanner. This is not stopped: kvault knows credential shapes and its own stored values, not which of your business data is sensitive. Decoys and egress alerts may catch the agent before it gets this far, but do not close this gap.
- Use the session token it was given until the command ends.
- Attempt to leave the sandbox. The sandbox is the operating system's deny-list mechanism, not a virtual machine: a kernel or sandbox bug, or a way out through a system service that the profile does not close, defeats it.

**A hijacked agent, not sandboxed:** all of the above, and also: read any file its user can read, including other credentials on the machine and, on the kvault host, kvault's own master key if it is kept in a file; open its own network connections; read other processes' environments. Without a sandbox kvault protects only the secrets that exist nowhere else on that machine.

**A hostile upstream:** keep what it is sent; transform a credential before echoing it so that scrubbing does not recognise it; return an issued credential in a shape capture does not know.

**Someone who steals a session or agent token:** use it, from an address it is allowed at, until it expires or is revoked.

## Not defended at all

- Compromise of the kvault host or of the master key.
- A malicious operator or administrator.
- Protocols other than HTTP(S) and WebSocket: database connections, SSH, anything that pins certificates.
- Secrets that must be used inside the calling process.
- Availability: kvault is a single process and a single point of failure for everything routed through it.

## How this has been checked

Automated tests (including tests that run real commands inside the sandbox and try each way out), five acceptance rounds and more than twenty adversarial rounds, all carried out by AI agents. No person has audited the code and no professional penetration test has been done. Several of those rounds found serious bugs that earlier rounds had missed; the honest reading is that more remain.

The identity provider, security keys and AWS in the tests are stand-ins. The sandbox has been exercised on one macOS version. `--from-command` has not been run against a real secret manager.

Use it where a mistake is affordable: secrets that can be rotated, behind rules that bound the damage. Have it audited before it guards anything that cannot be.

## Reproducing the checks

```sh
go test -race ./...        # the whole suite; about a quarter of an hour
go test -run 'TestRedTeam|TestAdv|TestRound' .     # the adversarial tests only
go test -run TestPhase5_SandboxHolds -v .          # the sandbox, against real commands (macOS)
./build.sh verify          # the binary is reproducible from source
```
