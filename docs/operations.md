# Running a node: stopping, replacing, recovering

What to do when a node must stop, and what is lost each time. The design behind it is in
[design.md](design.md), section 10.

## What a node holds in memory only

| State | On a stop | On a hand-over |
| --- | --- | --- |
| Grants (user keys) | lost: owners grant again | move, if the grant allows a successor |
| Devices, record floors, spending limits, delegations | restored from the log (`credentials serve`); lost with an enclave | devices, floors and limits move |
| Operations that wait for a code or an approval | lost: the caller starts over. A planned stop waits for them | lost, unless `credentials drain` waited for them |
| That a call with an idempotency key ran | restored from the log (`serve`); lost with an enclave | moves |

An enclave has no storage of its own: one that starts is always a new node with a new key.

## Stopping

Send SIGTERM (or SIGINT) to `credentials serve` or `credentials host`, and wait for it to exit:

1. New calls (`serve`) or connections (`host`) are answered 503 with the code `draining`: a
   load balancer or a caller tries again later or elsewhere. They were not run. `serve` still
   takes answers, approvals and the calls that go on after them until no operation waits, for
   at most three quarters of `--drain-timeout`; then it takes nothing.
   An approval may take 5 minutes: to wait for every one, set `--drain-timeout 400` (and
   `TimeoutStopSec` above it).
2. Requests that run are answered. The acts they made are in the log before their answer.
3. It exits with 0 when nothing was cut, or with 5 after `--drain-timeout` (130 seconds; a
   call may take 120, a browser fill up to 300).

A second signal ends it at once. An act that was cut may have reached its destination: its
`use` entry has no `done` entry after it. A caller that signed it with an idempotency key can
repeat it safely against the restored log or a successor, not against an unrelated new node.

With systemd, give the drain its time:

```ini
[Service]
ExecStart=/usr/local/bin/credentials host --enclave-cid 16 --log-dir /var/lib/credentials
KillSignal=SIGTERM
TimeoutStopSec=140
```

**`credentials host` can restart without its enclave.** The enclave keeps its key, its grants
and what waits, and opens its log link again. It asks what the log ends with first, so give
the host the same `--log-dir`. The first act after the restart may be refused with
`log_unconfirmed`, before anything was sent; send it again.

**An enclave** has no signals. First have its node start nothing new, and wait for the owners
who are at a code or an approval, while the host still runs:

```sh
credentials drain --cid 16      # 0: nothing waits; 5: something still did after 660 s
```

`--undo` has it start new calls again. Then stop `credentials host` and wait for it: every call
reaches the node through it, so once it exited with 0 nothing runs in the enclave. Only then
`nitro-cli terminate-enclave`. This ends the node for good.

## Replacing a node

| Why | What to do | Owners |
| --- | --- | --- |
| A newer release | Start its enclave beside the old one, `credentials hand-over --from-cid A --to-cid B --statement successor.json --bundle successor.sigstore.json`, point `credentials host` at the new one, then stop the old one | nothing to do, except grants made `without_successor` |
| The instance must go (maintenance, retirement, another size) | Start the same image on another instance and hand over to it, as below | nothing to do, except grants made `without_successor` |
| The node crashed, or the instance is gone, and it had a [standby](#a-standby) | nothing: the standby takes its place. Admit a new standby | nothing to do, except grants made `without_successor` |
| The same without a standby | Start a new node | grant again; an app that checks the successor statement can do it in the background (`regrant`) |

One `credentials host` keeps the logs of every enclave on its instance and relays their egress,
but forwards clients to one (`--enclave-cid`). So the order for a newer release is:

1. Start the new enclave while the host runs. Look at it before anything moves, through a
   second host with ports of its own:

   ```sh
   credentials host --enclave-cid 17 --listen 127.0.0.1:8701 \
     --log-port 5102 --egress-port 5101 --log-dir /var/lib/credentials
   curl 'http://127.0.0.1:8701/attestation?nonce=<base64url>'
   ```

2. `credentials drain --cid A`, then `credentials hand-over`. From here the old node refuses every act, and there is no way back
   to it. If the command fails, run it again with the same two enclaves: an old node that
   handed over already gives the same package again, to that successor only.
3. Restart the host with the CID of the new enclave. Until then clients get `handed_over`.
4. Terminate the old enclave.

### To another instance

Without a statement a node hands over only to a node of its own image: each enclave compares
the PCRs of the other with its own. With a statement the same commands move it to a newer
release on another instance.

On the new instance, with its enclave (CID 16) and its `credentials host` running:

```sh
credentials hand-over --to-cid 16 --listen 127.0.0.1:8702
```

On the old one, through a tunnel, so that nobody else reaches the port:

```sh
ssh -N -L 8702:127.0.0.1:8702 new-instance &
credentials hand-over --from-cid 16 --to 127.0.0.1:8702
```

`--listen` takes one connection and ends; start it again to try again. Whoever reaches it
first with an enclave of the same image could give the new node a state of their own: it then
refuses yours, before the old node stops, and you start a new enclave. The tunnel sees
attestation documents and ciphertext only.

Move the clients (DNS, load balancer) once the command says `handed over`, and keep both log
directories: the log goes on in the new one.

## A standby

A hand-over needs the old node to be alive. A standby is for the day it is not: an enclave of
the same image, on another instance (better in another zone) with the same `--log-bucket`, that
reads the log of the node as it grows. When the node is gone it becomes that node, with the same
key, `GET /identity` and log. Owners grant nothing again, callers sign as before, and limits,
revocations, floors and idempotency keys go on. Lost are operations that wait for a code or an
approval, open connections, and grants made `without_successor`.

1. On the second instance, start the enclave and its host. The address is that of the
   `credentials host` of the node, not of a load balancer; `--listen` of the node must be
   reachable from here:

   ```sh
   credentials host --enclave-cid 16 --log-dir /var/lib/credentials --listen 0.0.0.0:8700 \
     --log-bucket ap-northeast-2/123456789012/credentials-log --standby-of 10.0.1.10:8700
   ```

2. Have the node admit it, through a tunnel as for a hand-over [to another
   instance](#to-another-instance). On the second instance:

   ```sh
   credentials hand-over --to-cid 16 --listen 127.0.0.1:8702
   ```

   and on the one of the node, which goes on serving:

   ```sh
   credentials standby admit --cid 16 --to 127.0.0.1:8702
   ```

   Each enclave checks that the other runs its own image. The log of the node names the standby.
3. Put both hosts behind a load balancer that asks `GET /identity`. A standby answers nothing
   there until it is the node.

**How long the stop is.** The host of the standby asks the node every 2 seconds, and finds it
gone when it answered nothing for `--standby-after` (15 seconds by default), after it had
answered before. The standby then waits 20 seconds, so that no write of the node before is still
on its way, and reads the last entries: with the defaults some 40 seconds, plus what the load
balancer needs. This is the sum of the waits, not a measurement on instances. `credentials
standby take-place --cid 16` on the second instance skips the first wait.

**A wrong guess does no harm but the stop.** When the node was only cut off, it finds with its
next write that its place was taken and answers `handed_over` from then on. It never acts beside
the new one: S3 takes one object of a name, and before each act a node with a standby asks the
bucket whether another began a term.

**Afterwards**, terminate the enclave of the node before, and admit a new standby. The old
instance can run it, with a new enclave.

- A standby that is new to an old log reads it from the start. Measured with a store in memory
  (release build, Windows x86_64): 20,002 entries, 17 MB, in 1.2 seconds. With S3 each object is
  a request, 16 side by side; that is not measured. Admit it long before it is needed: its
  enclave prints a line when it has a seat, and warns while it cannot read the log.
- A standby whose enclave restarted knows nothing: admit it again.
- The log file on the second instance starts where its enclave took the place. The whole log is
  in the bucket.
- While the bucket does not answer, nothing takes a place, as no node acts then.

## So that a stop needs no owner

- A node with a [standby](#a-standby) goes on after a stop of some 40 seconds.

- An owner that grants to two nodes keeps working when one stops without a hand-over; the app
  sends its calls to the node that answers. See [several nodes](#several-nodes).
- An app that keeps the owner's consent (`SuccessorPolicy::Automatic`) grants again to a
  verified node when it starts. To reach apps that are closed, send a silent push that wakes
  them; the push needs to say only that the node changed (`GET /identity`), never a secret.

## Several nodes

A signed call names one node by its key; any other refuses it. So a load balancer in front of
several must send each request to the node it is for. Give each an address by its key:

```
https://nodes.example/node/<node log key>/call
```

A node answers under `/node/<its own key>/...` as it does without, and answers 421
(`other_node`, not run) under the key of another. Owners' devices and callers take
`https://nodes.example/node/<key>` as the URL of the node. With nginx, one map entry a node:

```nginx
map $uri $node {
    default                 "";
    "~^/node/KEY_OF_A/"     10.0.1.10:8700;
    "~^/node/KEY_OF_B/"     10.0.2.10:8700;
}
server {
    location /node/ {
        if ($node = "") { return 404; }
        proxy_pass http://$node;
        proxy_buffering off;          # /stream
        proxy_read_timeout 3600s;     # /stream
    }
}
```

**Two shapes**, and what each costs:

- **One node per owner.** Each owner grants to one node, chosen by the service (for example by
  a hash of the owner, kept in a table so it does not move when nodes are added). Limits are
  exact. When the node stops without a hand-over, its [standby](#a-standby) goes on; without
  one its owners wait until they grant again.
- **One bucket for all.** Give the nodes of one service the same `--log-bucket`: then a
  revocation, or a withdrawn device, sent to any one of them holds at all of them once it was
  answered with success. Otherwise send it to each.
- **Several nodes per owner.** The owner grants to N nodes and says so in each grant
  (`credentials grant --nodes N`, `grant_as_one_of`). Each node lets a caller make, and an item
  pay in a day or 30 days without approval, 1/N of the limit, rounded down: a limit of 5 calls
  over 2 nodes is 2 on each. The most of a single payment is not divided. Send the calls of
  one caller to one node and it has 1/N of its limit; spread them for all of it. When a node
  is added or gone for good, grant to all again with the new number. **Without `--nodes` each
  node allows the whole limit.**

Some state is of one node whatever the shape. What waits for a code or an approval is
continued on the node where it waits. An idempotency key is known to the node that ran the
call: repeat a call there, not on another node, or it may run twice. An approval and new
spending limits are signed for one node: send one to each. So is a revocation, unless the nodes
share a bucket.

## Restoring `credentials serve` from a backup

A backup of the log is older than the node: revocations, retired devices, record floors and
spending made since are not in it. Without `--log-bucket` or `--anchor` the node cannot tell.

| At start it says | Meaning | What to do |
| --- | --- | --- |
| `the log lacked N entries that the bucket holds` | The older copy was completed from the bucket | nothing |
| `the log bucket cannot be read` | It does not know whether the log is whole | restore access to the bucket and start again |
| `the log bucket holds another entry` | The log was changed, or two servers ran with one key | a new node with a new key; find out which |
| `cannot restore the node` after entries were added | The key records (`LOG.keys.jsonl`) are older than an owner in the log | restore the newest key records, or a new node with a new key |

There is no option to start anyway. A new node with a new key is always safe: it holds nothing
until owners grant to it.

## Checking afterwards

- `credentials verify <old log> <old key> --next <new log>` checks one chain across a
  hand-over.
- `GET /identity` names the node that answers. Apps compare it with the node they granted to.
- Entries of type `use` without `done` near the end of the old log are the acts to look at.

## Approving a release

The release workflow signs what it built, so its signature says that GitHub ran it at a tag of
this repository. Whoever takes over an account that may push tags gets that signature for code
of theirs. A release key is the answer: a person signs each release a second time, with an
OpenSSH key GitHub never sees. Nodes, the client library and `credentials` refuse a release
without it, from the first build that has the public key on.

**Set up**, once, on a machine of yours:

```sh
ssh-keygen -t ed25519 -f release-key -C "release key 1"      # give it a passphrase
ssh-keygen -t ed25519 -f release-key-2 -C "release key 2"    # the spare
```

Add the two `.pub` lines to `crates/continuity/trust/release_keys`, and release. Keep the spare
offline, somewhere else. Do not add either key to a GitHub account, and store neither in the
repository or in the secrets of a workflow.

**Each release** stays a draft until you approve it. In a clone you reviewed:

```sh
gh release download v1.2.0 --pattern 'measurements*'
credentials release approve --measurements measurements.json \
  --bundle measurements.sigstore.json --commit "$(git rev-parse 'v1.2.0^{commit}')" --key release-key
gh release upload v1.2.0 measurements.approval
gh release edit v1.2.0 --draft=false
```

`approve` checks the signature of the workflow and that the build is of the commit you name,
prints what it signs and has `ssh-keygen` sign it. Name the commit from your own clone: a commit
copied from the release page approves whatever is there. To be sure that the measurements are
those of the commit, build it with `build/reproduce.sh` first.

Whoever deploys the release gives the file on: `credentials hand-over ... --approval
measurements.approval`, `credentials grant ... --approval measurements.approval`, `approval` of
`client::verify_release` and `verify_successor`.

**A new key.** A release is checked with the keys of the build that checks it. So put the new
public key in, release that with an old key, and take the old key out in a later release.

**A lost key**: approve with the spare, and release a new pair with it. With both lost, no
release can be approved for the nodes and apps that are out: apps need an update from their
store, nodes a new start, and owners grant again.

**A stolen key** approves nothing alone: the signature of the workflow is needed too. Take it out
in the next release, approved with the other one. Builds that are out go on taking it.
