# Running a node: stopping, replacing, recovering

What to do when a node must stop, and what is lost each time. The design behind it is in
[design.md](design.md), section 10.

## What a node holds in memory only

| State | On a stop | On a hand-over |
| --- | --- | --- |
| Grants (user keys) | lost: owners grant again | move, if the grant allows a successor |
| Devices, record floors, spending limits, delegations | restored from the log (`credentials serve`); lost with an enclave | devices, floors and limits move |
| Operations that wait for a code or an approval | lost: the caller starts over | lost |
| That a call with an idempotency key ran | restored from the log (`serve`); lost with an enclave | moves |

An enclave has no storage of its own: one that starts is always a new node with a new key.

## Stopping

Send SIGTERM (or SIGINT) to `credentials serve` or `credentials host`, and wait for it to exit:

1. New requests are answered 503 with the code `draining`: a load balancer or a caller tries
   again later or elsewhere. They were not run.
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

**An enclave** has no signals. Stop `credentials host` first and wait for it: every call
reaches the node through it, so once it exited with 0 nothing runs in the enclave. Only then
`nitro-cli terminate-enclave`. This ends the node for good.

## Replacing a node

| Why | What to do | Owners |
| --- | --- | --- |
| A newer release | Start its enclave beside the old one, `credentials hand-over --from-cid A --to-cid B --statement successor.json --bundle successor.sigstore.json`, point `credentials host` at the new one, then stop the old one | nothing to do, except grants made `without_successor` |
| The instance must go (maintenance, retirement, another size) | Start the same image on another instance and hand over to it, as below | nothing to do, except grants made `without_successor` |
| The node crashed, or the instance is gone | Start a new node | grant again; an app that checks the successor statement can do it in the background (`regrant`) |

One `credentials host` keeps the logs of every enclave on its instance and relays their egress,
but forwards clients to one (`--enclave-cid`). So the order for a newer release is:

1. Start the new enclave while the host runs. Look at it before anything moves, through a
   second host with ports of its own:

   ```sh
   credentials host --enclave-cid 17 --listen 127.0.0.1:8701 \
     --log-port 5102 --egress-port 5101 --log-dir /var/lib/credentials
   curl 'http://127.0.0.1:8701/attestation?nonce=<base64url>'
   ```

2. `credentials hand-over`. From here the old node refuses every act, and there is no way back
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

## So that a stop needs no owner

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
  exact. When the node stops without a hand-over, its owners wait until they grant again.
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
