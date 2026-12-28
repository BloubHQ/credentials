# Policy reference

A policy is JSON. Unknown members are refused everywhere, including next to a tag:
`{"from": "fixed", "method": "GET", "path": "/x", "junk": 1}`, `{"do": "open", "junk": 1}`
and `{"kind": "body", "junk": 1}` are errors, not the plain forms. A device signs it with
`DeviceKey::sign_policy`, which also checks every rule below; an error names the place and
the rule, for example `policy invalid at operations[0].steps[1].inject[2]: header must be a
token, not reserved, and set once`. `Policy::summary()` prints a policy as one line per
field, caller, operation and step, for the owner to read before signing; a line that starts
with `!` marks something that widens what the caller may do; `summarize` gives the same in
structured form with risk flags ([Summaries and risk flags](#summaries-and-risk-flags)).
The JSON Schema of the format is `crates/engine/policy.schema.json`
([JSON Schema](#json-schema)).

```text
Policy
├── item:       ItemBinding          optional: a kind of item (see Typed items)
├── fields:     [FieldSpec]          1–32 (a secret may hold a session: expiry and renewal)
├── callers:    [Caller]             1–32
└── operations: [Operation]          1–16
    ├── name
    ├── input:  raw | json | rlp     (operations with no connection)
    ├── payment: amount, currency    optional: checked against the owner's spending limits
    ├── approval: true               optional: every use waits for the owner's approval
    ├── vend: lifetime_ms, expires   optional: hands back a credential minted from the secret, bounded
    └── steps:  [Step]               1–64
        ├── open     connection: https | tls | websocket | udp | dtls | browser, destinations, identity
        ├── send     https: request (caller contract | fixed) + inject;  tls: template;  browser: fill
        ├── receive  https: the response of the send;  tls: until a delimiter;  + capture
        ├── compute  into a name, from a template
        ├── run      site code or a reviewed library in the sandbox; output only to its origin
        ├── await    a challenge: a code from the owner's device, or a site the node polls
        ├── return   https: response projection;  tls: relay;  browser: nothing;  none: template
        ├── repeat   steps run 1–8 times, until a test of a value no secret influences
        └── if       then | else, on a test of a value no secret influences
```

Names (fields, callers, operations, temporaries, computed values, path parameters) are
tokens: 1 to 64 of `A–Z a–z 0–9 - _`.

This format replaces the operations of kind `http`, `stream` and `derive`. A policy of the
old format is converted with `credentials policy upgrade old.json --out new.json` (or
`engine::policy::legacy::upgrade_json`): see [Converting a policy](#converting-a-policy).
A converted policy is a new policy and **must be signed again**; the signing domain changed
too (`policy/v4`), so no old signature verifies.

## Fields

```json
{"name": "password", "secret": true, "optional": false, "guessable": true}
```

| Member | Meaning |
| --- | --- |
| `name` | Token, unique in the policy. |
| `secret` | A secret is tracked by the template analysis and searched for in responses. A public value (a user name, a client id) is not. |
| `optional` | The record may lack it: a value an operation fills in later, such as an access token. |
| `guessable` | Secret only. A value with few possibilities (PIN, password a person chose). A derivation may depend on it only through `len`: a hash, MAC, signature or encryption of it lets a guess be checked. |
| `session` | Secret only. The field holds a session the node obtains (a cookie, a bearer token): how long it lasts, where its expiry goes and how it is renewed. See [Sessions](#sessions). |

A record holds at most 32 fields and 16 MiB in all.

## Callers

```json
{"name": "billing-agent", "key": "<CallerPublicKey, base64url>",
 "operations": ["refresh", "call"], "limit": {"count": 100, "window_ms": 60000}}
```

Each call carries an `Authorization` that `CallerKey::authorize` makes: an Ed25519 signature
over the node key, the owner, record id and generation, the operation, the SHA-256 of the
request (or stream exchanges, or input), the time and a random 16-byte nonce. A node accepts
it within ±5 minutes of its clock, once. `limit` (optional) allows `count` calls (1 to
1,000,000) per `window_ms` for this caller on this record. The caller name is written to each
log entry.

### Idempotency keys

A caller whose answer got lost cannot tell whether its call ran. It may sign an
`idempotency_key` (1 to 128 visible ASCII characters) with a call and, when no answer comes,
sign the same call again under the same key. The node then answers the repeat and does not run
the operation again:

| The first call | A repeat gets |
| --- | --- |
| ran, its answer is held | the same answer, and the same new record if there was one, even when it was signed with the old record |
| still runs | `call_in_progress` (HTTP 409): ask again |
| ran, its answer is no longer held (a restart, a hand-over, no room) | `call_repeated` (HTTP 409) |
| failed before its first log entry | nothing was sent, so it runs |
| asked for something else (operation, record, body or delegation) | `idempotency_mismatch` (HTTP 400) |

A failure after the first log entry counts as having run: the repeat gets the same error. To
try such an act again on purpose, use a new key.

A key belongs to the caller's public key and the owner. It is remembered for one hour after the
call ended, at most 10,000 keys per owner and 100,000 per node (`repeats_full`, HTTP 429,
before the call runs), and answers are held in memory only, up to 4 MiB per owner and 64 MiB
per node. What a stream already delivered is not held. The log entry of each act names the key,
so a node restored from its log and a successor both refuse a repeat rather than run it; a
new node that has neither the log nor the state does not know the key. Going on with a waiting
operation (`resume`) is a call of its own and takes a key of its own. A repeat of a call
that waits gets the same `pending` reply, also once that wait lapsed: start over with a new
key. A repeat does not count
against `limit`.

## Operations

An operation is a name, an optional input schema and 1 to 64 steps over at most one
connection:

```json
{"name": "call",
 "steps": [
   {"do": "open", "connection": "https",
    "destinations": [{"host": "*.api.example.com", "port": 443}],
    "identity": {"cert": "{{cert}}", "key": "{{key}}"}},
   {"do": "send",
    "request": {"from": "caller", "methods": ["GET", "POST"],
                "paths": ["/v1/repos/{repo}/issues", "/v1/repos/{repo}"],
                "headers": ["Accept", "Content-Type"],
                "query": [{"name": "page", "min": "1", "max": "100"},
                          {"name": "state", "one_of": ["open", "closed"]}]},
    "inject": [{"target": {"kind": "header", "name": "Authorization"},
                "template": "Bearer {{access_token}}"},
               {"target": {"kind": "path_param", "name": "repo"}, "template": "{{repo_id}}"}]},
   {"do": "return", "response": {"headers": ["ETag"],
                                 "body": {"json": ["/total", "/items/*/id", "/items/*/title"]}}}
 ]}
```

The kind of connection decides what `send`, `receive` and `return` mean:

| Connection | `send` | `receive` | `return` | What the caller sends |
| --- | --- | --- | --- | --- |
| `https` | One request on its own TLS connection (HTTP/2 or HTTP/1.1, chosen by ALPN; see [HTTP versions and gRPC](#http-versions-and-grpc)): `request` and `inject`. | Reads the response of the `send` just before it, for its captures. | `response`: the projection of the last response, which may be streamed. | A request within the contract of each `send` that takes it. |
| `tls` | Writes a rendered `template`. | Reads up to and including the first of `until` (1 to 8 delimiters of 1 to 256 bytes). | `relay`: which of the caller's exchanges run after the steps. | Exchanges, each matched against `relay`. |
| `websocket` | The first is the handshake (an HTTPS `send` with a GET); each later one writes a message: `frame` and `template`. | After the handshake, reads its answer's headers; later, the next message. | `relay`: which of the caller's frames go to the server, and whether the server's go back. | Signed frames, each matched against `relay.frames`. |
| `browser` | The first is the handshake with the CDP endpoint (as for a WebSocket); each later one is a `fill` the node runs itself. | — (refused) | Nothing: the outcome and the page's final origin go back. | At most the handshake request, within its contract; no CDP command. |
| none (no `open`) | — | — | `template`: the output. | Its `input`, checked by the `input` schema. |

Rules for every operation:

- `open`, when present, is the first step; an operation opens one connection. Without it the
  operation has no connection and only `compute` and `return` are allowed.
- `return` is the last step, and every operation ends with one.
- On HTTPS, a `receive` follows the `send` whose response it reads; at most 8 sends.
- `compute` may appear anywhere after `open`.
- `run` needs an HTTPS connection and may appear anywhere after `open`.
- `await` may appear in an HTTPS operation or one with no connection, at most 4 times; on
  TLS only for a code and only directly after `open`, before any other step (the node
  connects after it: see [`await`](#await)); not on UDP, a WebSocket or a protocol
  connection, whose connection would stay open while it waits.
- `run` and `await` are refused on a WebSocket and a browser; `receive` on a browser.
- `repeat` and `if` hold `send`, `receive`, `compute` and nested loops or branches (2 deep),
  in an HTTPS operation or (only `if`) one with no connection (see
  [Loops and branches](#loops-and-branches)).

Protocol connections (SSH, PostgreSQL, SMTP, IMAP, Redis) fit the same steps: each kind says
what its `send`, `receive` and `return` carry, and the template analysis stays the same (see
[Protocol connections](#protocol-connections)). Other kinds (MySQL, MQTT, AMQP) are not implemented yet; a browser over CDP is
[Browser fills](#browser-fills).

### `open`

| Member | Meaning |
| --- | --- |
| `connection` | `https`, `tls`, `websocket` (always `wss`), or a [protocol connection](#protocol-connections): `ssh`, `postgres`, `smtp`, `imap`, `redis`; `udp` (see [UDP](#udp)); `dtls` (see [DTLS](#dtls)); or `browser` (a CDP endpoint over `wss`; see [Browser fills](#browser-fills)). |
| `destinations` | 1–32 hosts and ports. `*.example.com` matches exactly one label (`eu.example.com`, not `example.com` or `a.b.example.com`); `*.` must be followed by at least two labels, so `*.com` is refused. Hosts are lowercase labels of `a–z 0–9 -` (at most 253 bytes), and the port is not 0. The caller's request or stream names one of them. |
| `identity` | Optional client certificate for mutual TLS: two templates, handed to the transport only. |
| `protocol` | HTTPS only, optional: `h2` or `http1` pins the HTTP version. Without it the node offers both by ALPN and takes what the server picks. A pinned version the server does not agree to fails the call before the request is written (no downgrade). |
| `limits` | For a WebSocket, a browser or an operation whose response is streamed, optional: `idle_ms` (default 30 s, at most 120 s), `duration_ms` (default 10 min, at most 1 h) and `bytes` (both ways together; default 64 MiB, at most 1 GiB). On a browser the defaults are 10 s, 60 s and 16 MiB, and the duration is at most 5 minutes. Reaching one ends the connection. |

### `send` on HTTPS

`request` is `{"from": "caller", ...}`, the caller's request within a contract, or
`{"from": "fixed", "method": "POST", "path": "/oauth/token", "destination": {...}}`, a
request the policy fixes. A fixed request needs a `destination` unless the connection has
exactly one concrete destination; its path is checked like a caller's (strict) and a
placeholder in it is a whole segment.

#### The caller contract

| Member | Meaning |
| --- | --- |
| `methods` | Methods the caller may use (required): `GET HEAD POST PUT PATCH DELETE OPTIONS PROPFIND REPORT MKCOL COPY MOVE`. |
| `paths` | 1–32 path **templates** the caller's path (without its query) must match exactly. |
| `headers` | Headers the caller may set (none by default), each a token. A header an injection sets cannot also be a caller header. |
| `query` | Query parameters the caller may send (none by default), at most 32. |
| `encoded_percent` | `true` allows `%25` in the caller's path. Off by default (strict). |
| `override_params` | `true` allows the method-override parameter names in the query and the body. Off by default. |
| `body` | What the body may hold: `{"json": {"members": [...]}}` or `{"form": {"fields": [...]}}` (see [The body contract](#the-body-contract)). Without it any body of at most 8 MiB is sent as the caller wrote it. |

A path template is segments separated by `/`:

| Segment | Matches |
| --- | --- |
| a literal (`repos`, `{repo}`) | exactly that text. A `{name}` segment is a placeholder: it must be a path parameter the `send` injects, and the caller writes `{name}` there for the node to fill. |
| `*` | one non-empty segment that holds no `{` or `}`. |
| `**` (last segment only) | one or more remaining segments that hold no `{` or `}`. |

`/v1/**` matches `/v1/` and `/v1/a/b`, not `/v1` or `/v10/a`; list `/v1` too when the bare
path is allowed. Every template of a `send` holds each of its path parameters exactly once,
as a whole segment. A placeholder anywhere else (inside a segment, in the query) is refused,
in the policy and in the caller's request: the node fills `{name}` only where the owner put
it.

A query rule:

```json
{"name": "page", "required": false, "equals": "1", "one_of": ["1", "2"],
 "pattern": "[0-9]{1,3}", "min": "1", "max": "100"}
```

`name` is the name as the server reads it (percent-decoded; visible ASCII without
`& = # + %`). Without `equals`, `one_of`, `pattern`, `min` or `max` any value is allowed, and
the summary flags it. `pattern` is a regular expression the whole decoded value must match
(the `regex` crate: linear time, at most 256 bytes). `min` and `max` are decimal integers of
up to 80 digits; the value must then be one too. A value checked by a rule may not hold `+`
(servers disagree whether it is a space): write `%20` or `%2B`. `required` makes the
parameter mandatory.

The node checks the caller's request before it writes a log entry or opens a connection:

1. the destination is one of `open`, the method one of `methods`;
2. the path: it starts with `/`, is visible ASCII, holds no `#` and no `\`; holds no `%2f`,
   `%5c` or `%2e`; holds no `%25` unless `encoded_percent`; and no segment reads as `.` or
   `..`, or holds a separator, as sent, with its `;` parameters stripped, after one decoding
   and after a second decoding (also with `;` parameters stripped);
3. placeholders: only whole segments that are path parameters of the `send`, each once, none
   in the query;
4. the pathname matches one of `paths`;
5. the query: every parameter is listed, appears once, is not a name the `send` injects (case
   and percent-encoding do not matter), is not a method-override name unless
   `override_params`, and has an allowed value; every `required` one is present;
6. the body: at most 8 MiB, and unless `override_params` it names no method-override
   parameter as a form field (decoded), a top-level JSON member or a multipart part;
7. the headers: listed, each once, values of visible ASCII and tabs.

The method-override names are `_method`, `__method`, `_httpmethod`,
`x-http-method-override`, `x-http-method` and `x-method-override` (any case). Nobody can set
`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`,
`Expect`, `Accept-Encoding`, `Range`, `If-Range`, `Keep-Alive` or the method-override
headers; the engine sends `Accept-Encoding: identity` and `Connection: close`.

#### The body contract

```json
{"do": "send",
 "request": {"from": "caller", "methods": ["POST"], "paths": ["/v1/charges"],
             "body": {"json": {"members": [
               {"pointer": "/amount", "type": "number", "min": "1", "max": "500000"},
               {"pointer": "/currency", "equals": "EUR"},
               {"pointer": "/description", "type": "string", "optional": true}]}}},
 "inject": [{"target": {"kind": "header", "name": "Authorization"}, "template": "Bearer {{key}}"}]}
```

| `body` | The caller's body |
| --- | --- |
| `{"json": {"members": [...]}}` | A JSON value, checked like a [JSON input](#input-schemas): closed (a member that is not declared is refused), duplicate member names refused (also when one is written with escapes), the same member rules, `set` members written by the node. |
| `{"form": {"fields": [...]}}` | `application/x-www-form-urlencoded`: 1 to 32 fields with the rules of [query parameters](#the-caller-contract) (`required`, `equals`, `one_of`, `pattern`, `min`, `max`). Every field the caller sends is listed, once (names compared in any case); empty fields and malformed escapes are refused; `+` reads as a space. |

The node does not send the caller's bytes: it sends the body **it wrote again** from what it
checked (JSON compact, numbers as written; every form byte but `A–Z a–z 0–9 - . _ ~`
percent-encoded), with `Content-Type: application/json` or
`application/x-www-form-urlencoded`. So a server reads the values the node checked, whatever
its parser does with duplicates, `;`, `+` or whitespace, and a signature over `$body` covers
those bytes. A body the contract checks is at most 1 MiB. When signing, a `send` with a body
contract:

- is an HTTPS request, not gRPC, and injects no body;
- names `Content-Type` and `Content-Encoding` neither as a caller header nor as an injected
  one (another content type would make the server read the body as another format: a JSON
  body read as a form can hold any field);
- shares it: every `send` of the operation that takes the caller's request declares the same
  body contract, or none does.

#### Injections

| `target` | Effect |
| --- | --- |
| `{"kind": "header", "name": "Authorization"}` | Sets a header (once). |
| `{"kind": "query", "name": "signature"}` | Appends a query parameter (the value is percent-encoded). The name must be a token, and the caller may not send it. |
| `{"kind": "path_param", "name": "token"}` | Replaces the `{token}` segment of the path. |
| `{"kind": "body"}` | Sets the body (at most one per send). |

Headers and query parameters go on the wire in the order the injections are listed, after the
caller's.

#### Injection order

A template of an injection reads the request **as it is sent**: `$path`, `$pathname`,
`$query`, `$target_uri` and `$query_param` with every path parameter filled and every
injected query parameter appended, `$header` with every injected header, `$body` with the
injected body, but never what the injection itself sets. So a signature covers what the
policy puts in the request as well as what the caller sends, and an injection depends on
each other injection whose target lies in a component its template reads:

| The other injection sets | Read through |
| --- | --- |
| a path parameter | `$path` `$pathname` `$target_uri` |
| a query parameter `n` | `$path` `$query` `$target_uri` `$query_param("n")` (under any case and percent-encoding) |
| a header `n` | `$header("n")` (any case) |
| the body | `$body` |

The injections render in dependency order, the listed order breaking ties: the first listed
injection whose dependencies have all rendered goes next. Dependencies are known from the
policy alone (a component is named by a literal), so signing checks them exactly:

- injections that read each other, directly or through others, form a cycle and the policy
  is refused (`injections read each other's components in a cycle`);
- a template that names the header or query parameter its own injection sets is refused
  (`a template reads the header or query parameter its own injection sets`);
- a variable that holds the injection's own target holds the request without it: in a query
  injection `$query` lacks that parameter, in a path parameter `$path` keeps its own
  `{name}` as written, and in the body's injection `$body` is the caller's body.

`$header("name")` reads a header the contract lists (the caller's) or one the `send` injects,
in a caller request or a fixed one; `$query_param("name")` the same for query parameters. A
fixed request still has no caller headers to read. A value the policy injects carries its
properties into every variable that holds it: a secret put in the path makes `$path`,
`$pathname` and `$target_uri` tainted, an injected header is to `$header` exactly what its
template is, and every rule of [the analysis](#the-analysis) applies as if the secret had
been written in place of the variable. A rendered value that holds such a variable is a
tainted rendered value, so a server that echoes it has the response dropped
([Secure defaults](#secure-defaults)).

The signature of RFC 5849 section 1.2 with every `oauth_*` parameter in the query (section
3.5.3), the signature listed first and rendered last, over the query as sent without itself:

```json
{"name": "oauth1-query",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "photos.example.net", "port": 443}]},
  {"do": "send", "request": {"from": "caller", "methods": ["GET"], "paths": ["/photos"], "query": [{"name": "file"}, {"name": "size"}]},
   "inject": [
    {"target": {"kind": "query", "name": "oauth_signature"}, "template": "{{ b64(hmac_sha1(pct(consumer_secret) + \"&\" + pct(token_secret), $method + \"&\" + pct($scheme + \"://\" + $authority + $pathname) + \"&\" + pct(sorted_params($query)))) }}"},
    {"target": {"kind": "query", "name": "oauth_consumer_key"}, "template": "{{ consumer_key }}"},
    {"target": {"kind": "query", "name": "oauth_token"}, "template": "{{ token }}"},
    {"target": {"kind": "query", "name": "oauth_signature_method"}, "template": "HMAC-SHA1"},
    {"target": {"kind": "query", "name": "oauth_timestamp"}, "template": "{{ $unix }}"},
    {"target": {"kind": "query", "name": "oauth_nonce"}, "template": "{{ $nonce }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

### `send` on TLS

`{"do": "send", "template": "a1 LOGIN {{user}} {{password}}\r\n"}` writes the rendered
template.

### UDP

`"connection": "udp"` is for request and response protocols over datagrams that protect
their own messages with a MAC (RADIUS with Message-Authenticator, DNS with TSIG, STUN with
MESSAGE-INTEGRITY): each `send` writes its rendered template as one datagram, each `receive`
reads one datagram (`until` is empty) and captures from it, as on a TLS stream. The
destination is fixed by the policy like any other; the node connects its socket to the
address it resolved, so datagrams from any other address are dropped.

There is no TLS: what a datagram carries is readable on the path, and in an enclave by the
host that relays it. So:

- a `send` template on `udp` must not be tainted: a secret may go only through a one-way
  function (`hmac_md5(secret, message)`, `hmac_sha256`, a signature), never as itself or
  encrypted under a key some operation may use elsewhere, and a `guessable` field not at all
  (a MAC of a password is a test for each guess); the policy is refused at signing
  otherwise;
- `identity`, `protocol` and `limits` are refused on `udp`;
- a receive waits at most 10 seconds in all and sends the last datagram again after 1, 2 and
  4 seconds without an answer (the retransmission of RFC 2865 and RFC 8489); a datagram
  is at most 65,507 bytes;
- the `return` takes `relay` only, like a TLS stream: each caller exchange is one datagram
  and its `until` is empty, the answer is one datagram, searched for reflected secrets like
  every read.

The summary flags each `udp` operation with `plain_datagram`. For a protocol that needs
its messages encrypted, use [DTLS](#dtls).

### DTLS

`"connection": "dtls"` is DTLS 1.2 or 1.3 (RFC 6347, RFC 9147) over the datagram path of
`udp` (the same connected socket, or in an enclave the same datagram relay, `udp/host:port`
in `--allow`), for request and response protocols over DTLS (CoAP over DTLS, LwM2M). The
node offers DTLS 1.3 and takes 1.2 when the server offers only that.

```json
{"do": "open", "connection": "dtls", "destinations": [{"host": "coap.example.com", "port": 5684}],
 "pins": ["sha256/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="]}
```

- **The server is checked before anything is sent.** The handshake must complete and the
  server's leaf certificate pass the verifier of a `tls` connection: a chain to the node's
  roots, the validity period, the server-authentication usage, and the destination's host
  name. With `pins` (at most 16, each `sha256/` and the standard base64 of the SHA-256 of
  the certificate's DER `SubjectPublicKeyInfo`, as `openssl x509 -pubkey | openssl pkey
  -pubin -outform der | openssl dgst -sha256 -binary | base64` prints it) the key must also
  be one of them; a self-signed certificate is accepted only with a pinned key, as its own
  root, and must still be valid and name the host. `pins` are for `dtls` only. The DTLS
  library hands over the leaf only, not the intermediates the server sends, so a server
  issued through an intermediate (almost every public CA) needs it in `intermediates`: at
  most 8, each the padded standard base64 of a DER certificate of at most 8 KiB, the body of
  its PEM as `openssl x509 -outform der | base64 -w0` prints it (not the unpadded URL-safe
  base64 of the protocol's byte fields). They widen nothing: the chain must still end at one
  of the node's roots. A certificate under an intermediate the policy does not list is
  refused. List every current intermediate of the issuer for the server's key type, not only
  the one its certificate has today: a CA can issue from several at once and pick one per
  certificate (Let's Encrypt does, from an RSA set and an ECDSA set, and rotates them), so a
  renewal on the server can move to another with no change on the owner's side. A node from
  before `intermediates` refuses a policy that lists them.
- Suites: ECDHE (X25519, P-256, P-384) with ECDSA and AES-GCM or ChaCha20-Poly1305 on 1.2,
  `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` on
  1.3; server signatures ECDSA P-256 with SHA-256 or P-384 with SHA-384. No PSK suite, no
  RSA certificate, no client certificate (a server that asks for one fails the handshake),
  no `tls_exporter`.
- Each `send` writes its rendered template as one record (1 to 16,384 bytes), each `receive`
  reads one (`until` is empty) and captures from it. A `send` may hold secrets, as a TLS
  write may: the record is encrypted to the checked server.
- `identity`, `protocol` and `limits` are refused on `dtls`.
- The handshake takes at most 10 seconds, its flights resent on the timers of RFC 6347 and
  RFC 9147; a receive waits at most 10 seconds and sends the last record again (as a new
  record) after 1, 2 and 4 seconds without an answer. Records that fail authentication or
  replay one already read are dropped; at most 64 records wait to be read.
- The `return` takes `relay` only: each caller exchange is one record of 1 to 16,384 bytes
  with an empty `until`, at most 64; the answer is one record, searched for reflected
  secrets like every read (a hit ends the call with `reflection` and no read goes back).

A new pin, or dropping every pin, widens the policy in its diff.

### HTTP versions and gRPC

The engine builds every request in HTTP/1.1 form; the transport sends it over HTTP/2 when
the server picks `h2` by ALPN, and hands the answer back in HTTP/1.1 form (a chunked body, and
the HTTP/2 trailers after it). Its HTTP/2 client is synchronous and minimal: one stream per
connection, no server push, HPACK with Huffman, strict frame and field checks (a field name
must be a lowercase token, a value holds no control byte, connection-specific fields and
unknown pseudo-headers are refused, `content-length` must agree with the body).

```json
{"do": "send", "grpc": true,
 "request": {"from": "fixed", "method": "POST", "path": "/pkg.Service/Get"},
 "inject": [{"target": {"kind": "header", "name": "authorization"},
             "template": "Bearer {{access_token}}"},
            {"target": {"kind": "body"}, "template": "{{ hexdecode(message) }}"}]}
```

`grpc: true` makes the send a unary gRPC call: the body is one message, sent
length-prefixed (uncompressed) with `content-type: application/grpc` and `te: trailers`, and
the answer must be one uncompressed message, which becomes the body the projection and the
captures read. It needs `protocol: "h2"` on the `open`, a POST, and no `content-type` in the
request (the node sets it). `grpc-status` and `grpc-message` come in the trailers: project them
with `trailers` or capture them with `{"from": "trailer", "name": "grpc-status"}` (a trailer
capture falls back to the header of the same name, as a trailers-only gRPC answer carries it).

### WebSocket

```json
{"name": "live",
 "steps": [
   {"do": "open", "connection": "websocket",
    "destinations": [{"host": "stream.example.com", "port": 443}],
    "limits": {"idle_ms": 60000, "duration_ms": 1800000}},
   {"do": "send", "request": {"from": "fixed", "method": "GET", "path": "/v1/socket"}},
   {"do": "send", "frame": "text", "template": "{\"op\":\"auth\",\"token\":\"{{access_token}}\"}"},
   {"do": "receive", "capture": [{"source": {"from": "regex", "pattern": "\"session\":\"([a-z0-9]{1,64})\""},
                                  "into": {"kind": "temp", "name": "session", "secret": false}}]},
   {"do": "return", "relay": {
     "frames": [{"kind": "text",
                 "shape": {"json": {"members": [
                   {"pointer": "/op", "equals": "subscribe"},
                   {"pointer": "/channel", "type": "string", "pattern": "[a-z]{1,32}"}]}}}],
     "server": true}}
 ]}
```

- The first `send` is the handshake: an HTTPS `send` with a GET, no body and no gRPC, over
  HTTP/1.1. The node adds `Upgrade`, `Connection`, `Sec-WebSocket-Version` and a fresh
  `Sec-WebSocket-Key`; the policy and the caller cannot set those or
  `Sec-WebSocket-Extensions`. The answer must be `101` with `Upgrade: websocket`, the right
  `Sec-WebSocket-Accept`, no extension, and a subprotocol only if the request offered one.
- A later `send` writes one message: `frame` (`text` or `binary`) and a `template` (the
  first-message authentication of many APIs). A `receive` right after the handshake reads the
  headers of its answer; a later one reads the next message (`between`, `regex` or
  `all`).
- `return` takes `relay` only: `frames` (at most 16 rules; each has a `kind`, an optional
  `shape` and an optional `template`) and `server`. A caller's frame goes to the server only
  when it is signed for this call, in sequence, and matches the first rule of its kind: its
  data must hold against `shape` (an [input schema](#input-schemas): a closed JSON schema, or
  `raw` with a `pattern`); the node writes the checked data, or the rendered `template`, which
  may read it as `$input` and the fields (a template that reads `$input` needs a shape). A frame
  that matches no rule, has a bad signature or is out of sequence ends the connection. A rule
  with no shape, or a `raw` shape with no pattern, is flagged `frames_unpinned`.
- The server's messages go back to the caller only with `server: true` (flagged
  `server_frames`), after the stream search for secrets; pings are answered by the node.
- `run` and `await` are refused; at most one WebSocket is open per call.

A WebSocket and a streamed response are open connections: a caller holds at most 4 at once,
an owner 16, a node 256. The node logs one entry when one opens (the `use`) and one when it
closes, with why it closed, the status, and the messages and bytes each way.

### Browser fills

An agent drives a browser somewhere else (its own controller: click, read, navigate). When
a login form needs a secret, the agent calls the node, and the **node** types it: the agent
never sees the value, and neither does whoever carries the agent's traffic.

```json
{"name": "login",
 "steps": [
   {"do": "open", "connection": "browser",
    "destinations": [{"host": "cdp.browser.example.net", "port": 443}],
    "limits": {"duration_ms": 60000}},
   {"do": "send",
    "request": {"from": "caller", "methods": ["GET"], "paths": ["/devtools/browser"],
                "query": [{"name": "session", "pattern": "[0-9a-f]{32}", "required": true}]},
    "inject": [{"target": {"kind": "header", "name": "Authorization"},
                "template": "Bearer {{key}}"}]},
   {"do": "send", "fill": {
     "origin": "https://login.example.com",
     "fields": [{"selector": "input[name=id]", "template": "{{user}}"},
                {"selector": "#password", "template": "{{password}}"}],
     "submit": {"selector": "form#login"},
     "wait_ms": 5000}},
   {"do": "return"}
 ]}
```

**Who connects.** The node connects to the CDP endpoint the policy fixes (`open`
destinations), over TLS from inside the enclave, through the same transport as a WebSocket.
The caller does not relay CDP to the node, for two reasons: CDP carries the value of a fill
in the clear inside its WebSocket, so a relay would read every value typed; and a relay
could answer for the browser (a page at the right origin that is not). The caller chooses
at most the handshake request within its contract (above: which browser session, by a query
parameter of a fixed pattern); the policy may inject the endpoint's own credential.

- The first `send` is the handshake: an HTTPS `send` with a GET, as for a
  [WebSocket](#websocket).
- Each later `send` is a `fill` (at most 8): nothing else, and no `receive` (nothing of the
  page is read into the operation). `compute` may come between.
- `return` takes nothing (`{"do": "return"}`): the caller gets the outcome only. There is no
  relay: the caller cannot send a CDP command through the node.
- `run` and `await` are refused.

| `fill` member | Meaning |
| --- | --- |
| `origin` | The page: exactly `https://host` or `https://host:port`, lowercase, no path. Only `https`. |
| `fields` | 1 to 16: `selector` (a CSS selector, 1 to 256 bytes of printable ASCII, passed to the page as data), optional `frame` (below), `template` (the value; secrets allowed; it must render to UTF-8). Each a different element. |
| `submit` | `selector` and optional `frame`: a form the node submits (`requestSubmit()`) or an element it clicks. |
| `frame` | The origin of the frame that holds the element: a **direct child** of the top frame at that origin. Without it, the element is in the top frame. A frame of another origin than the page is flagged `frame_origin`. |
| `navigate` | Optional: a path on `origin` the node loads the page at first, so that nothing an earlier client planted in the document survives. At most 2048 bytes, no dot segment, no placeholder. |
| `wait_ms` | How long the node waits for each element to appear and for the page to leave after the submit: default 5000, at most 30000. |

**Keeping the agent's controller out.** The agent's own CDP client (its controller) drives
the same browser. While the node fills, that client must not read the page, its inputs,
screenshots or network. CDP cannot guarantee it by itself: any client of the endpoint may
attach to any page at any time, and a second session on the page the node holds is
invisible to the node (a target reports only whether *some* client is attached). So the
`open` of a browser connection may ask the endpoint for the browser alone, and name the
answer that says it was granted:

```json
{"do": "open", "connection": "browser",
 "destinations": [{"host": "cdp.browser.example.net", "port": 443}],
 "browser": {"exclusive": {"header": "cdp-exclusive", "value": "granted"}, "leave": "reload"}}
```

| `browser` member | Meaning |
| --- | --- |
| `exclusive` | `header` (a token, compared without case) and `value` (exactly, 1 to 256 bytes of visible ASCII) of the `101` answer to the handshake by which the endpoint says it handed the browser to the node alone: every other client (the agent's controller, a live view) cut off, none let in until the node's connection closes. The handshake request asks for it in whatever way the endpoint takes (a fixed query parameter or header). Without that exact header the node sends **no command** (`the endpoint did not hand the browser to the node alone`). Without `exclusive` the operation is flagged `browser_shared`. |
| `leave` | What the node leaves when the page still shows the document it filled after the last submit: `blank` (default: the fields blanked) or `reload` (blanked, then the page is loaded again with a GET of the fill's `navigate` path, or `/`, at its origin, and the outcome is `reloaded`). Never a reload, which could post the form again. |

When the node closes its connection, the endpoint lets the controller back in. By then:

- the page left the document it filled (`navigated`), or the node blanked the fields, and
  with `leave: reload` loaded the page again, so neither the fields nor whatever the
  document's scripts kept of the values in memory are there;
- in every case the node cleared the page's history (`Page.resetNavigationHistory`) and
  checked it holds one entry (`Page.getNavigationHistory`): the back/forward cache keeps a
  document with the values in its inputs, and `history.back()` would bring it back. A
  browser that keeps the history refuses the fill (`the browser kept the filled page in its
  history`) after the values went in: the caller is not told it succeeded;
- a fill that stops after a value went in (any refusal or error) blanks the fields filled
  so far on its way out, as far as the browser still answers.

What the node checks itself, besides the grant: no client is attached to any target of the
browser when it starts (a worker of the origin would see the request carrying the values),
and just before each value and before the submit it lists the targets again: a client
attached to a target it does not hold, or a second page at the origin, ends the fill before
the next value. A client attached to the page the node holds cannot be seen this way; that
is what `exclusive` is for.

What the node does, in order. The CDP commands it issues are exactly `Target.getTargets`,
`Target.attachToTarget`, `Target.detachFromTarget`, `Page.navigate`, `Page.getFrameTree`,
`Page.createIsolatedWorld`, `Runtime.callFunctionOn`, `Runtime.releaseObjectGroup`,
`Page.resetNavigationHistory` and `Page.getNavigationHistory`; never `Runtime.evaluate`.
The only code it runs in a page is four fixed functions of its own (`engine::cdp::FIND`,
`FILL`, `SUBMIT`, `CLEAR`), with the selector, origins and value as arguments.

0. With `exclusive`, the handshake's answer must carry the grant, or nothing is sent.
1. It picks the one `page` target whose URL is at `origin` (none, or two, refuses) and
   refuses when another client is attached to it or to any other target of the browser;
   then attaches (a flattened session).
2. For each field: it reads the frame tree; the top frame's URL (and the security origin the
   browser reports) must be at `origin`, and the element's frame must be the top frame or a
   direct child at the `frame` origin; a frame of any other origin is never used. In an
   isolated world of its own in that frame, `FIND` checks `location.origin` and
   `location.ancestorOrigins` in the page itself and looks up the selector, which must match
   exactly one element, in exactly one frame. A frame in another process is reached through
   its own target.
3. It reads the frame tree again: the same top frame and frame, with the same loaders. A
   navigation changes the loader, a frame swap the id; either refuses.
4. It lists the targets again (above), then `FILL` sets the value on the element found (an
   `input` other than `hidden`, or a `textarea`), after checking the origins again in the
   same task, so no navigation can come between that check and the value; a document that
   changed makes the element's id unknown and the call fail. It dispatches `input` and
   `change`.
5. It reads the frame tree again, as in 3.
6. The submit element is found and checked the same way, the targets listed again; `SUBMIT`
   runs on it. The node waits up to `wait_ms` for the top frame to load another document:
   `navigated`; otherwise `submitted`, and it blanks every field it filled (`CLEAR`), so a
   later reader of the page does not find the values there.
7. After the last fill: with `leave: reload`, a page that stayed is loaded again
   (`reloaded`); then the history is cleared and checked.

Every message of the browser is read strictly: an answer to a command the node did not send,
a second answer, an answer from another session, a binary message or JSON that does not
parse ends the fill; events are counted (at most 10,000) and dropped unread; a message is at
most 4 MiB, and a connection issues at most 2,000 commands. A refusal is
`Error::FillRefused` with a fixed text: nothing the browser or the page sent.

The call is an HTTP call (`{"kind": "http"}`, with the handshake request when its contract
takes one) and answers `{"kind": "fill", "fill": {"outcome", "origin", "fields",
"duration_ms", "log_seqs"}}`: `outcome` is `navigated`, `submitted` or `reloaded`, `origin`
the top frame's origin at the end (searched for secrets like any response). A browser
connection takes one of the open-connection slots while it runs (4 per caller, 16 per owner,
256 per node), and the node logs one entry when it opens (the handshake, as any request) and
one when it closes, with why (`navigated`, `submitted`, `reloaded`, `refused`, `idle`,
`duration`, `bytes`, `limit`) and the messages and bytes sent.

What CDP cannot give, and what stays trusted: the node cannot see the page's TLS through CDP
(the certificate and the connection are the browser's), and a browser that lies can show
any page at any origin. The browser behind the endpoint is trusted with the values, as is
the page at the origin, which reads them as it would from a person. A script of the page
(or one an earlier client planted in it, unless `navigate` reloads it) can read the field
back and keep it; the node blanks the fields when the page stays, but cannot stop that.
Every browser operation is flagged `browser_fill`. The endpoint's `exclusive` grant is a
statement of the endpoint, which the owner trusts with the browser anyway: the node cannot
check that the endpoint really cut the controller off. Once the controller is back, it has
the browser as before: the cookies and storage the login left (that is the point of the
login), and anything the site's own scripts kept where a script can read it (a value in
`localStorage`, say). The node's tests run against an in-process fake CDP endpoint; no real
browser or endpoint has been measured.

#### Typed browser fills

A `login` or `card` item fills a page without a hand-written template: its kind lists the
values a fill may put into a page (**roles**), and the owner picks the element of each by a
selector. `engine::item::ItemBinding::browser_fill` turns roles and selectors into the
`fill` the policy carries:

```text
{"fields": [{"role": "username", "selector": "#id"},
            {"role": "password", "selector": "#pw"},
            {"role": "totp", "selector": "#otp"}],
 "submit": {"selector": "form#login"}}
->
{"origin": "https://login.example.com",
 "fields": [{"selector": "#id", "template": "{{username}}"},
            {"selector": "#pw", "template": "{{password}}"},
            {"selector": "#otp", "template": "{{ totp(b32decode(totp)) }}"}],
 "submit": {"selector": "form#login"}}
```

| Kind | Page | Roles |
| --- | --- | --- |
| `login` | its pinned `origin`, exactly; top frame only | `username`, `password`, `totp` (RFC 6238, 6 digits, 30 s, from the seed) |
| `card` | the merchant's origin the owner names; a field may be in a direct child frame of another origin (a payment provider's), flagged `frame_origin` | `number`, `expiry` (as stored), `expiry_month` (its first two characters), `expiry_year` (after the `/`, as stored: `YY` or `YYYY`), `cvc`, `holder` |

The node holds a typed browser operation to the kind on every signature check, whoever wrote
the fill:

- the `open` asks for the endpoint's `exclusive` grant and `leave: reload`, so a typed fill
  never runs beside the agent's controller and never leaves the filled document in the page;
- the handshake carries none of the item's fields (no injection): the caller's own
  credential for its browser goes in its request, within its contract;
- each fill is at the kind's page origin (a login's pin, exactly: another scheme, port,
  subdomain or look-alike host is another origin), in the top frame unless the kind allows
  frames;
- each value is exactly one of the kind's role templates (`{{password}}`, never
  `{{password}}x` or `{{ b64(password) }}`), each role at most once per fill.

A card waits for the owner's approval of every use, browser fills included: nothing reaches
the endpoint, not even the handshake, before the approval. The approval shows the merchant's
page origin (not the CDP endpoint) and the masked card. A custom kind may name browser roles
too (`shape.browser`: `origin`, a pinned origin field; `frames`; `roles`, 1 to 16 of distinct
names and templates, each reading fields of the kind only), under the same rules.

### Protocol connections

`ssh` (with SFTP and local and remote port forwarding), `postgres`, `mysql`, `smtp`, `imap`,
`pop3`, `ftp` (over TLS only), `redis`, `mqtt`, `amqp` (0-9-1) and `amqp1` (AMQP 1.0) are
standard protocol families, never a site's:
the node signs in with the item's secret, runs the commands the policy fixes or shapes, and
hands back results after the reflection search. Each is its own client in the engine
(`engine::proto`), synchronous, with only modern algorithms.

```json
{"name": "deploy",
 "steps": [
   {"do": "open", "connection": "ssh",
    "destinations": [{"host": "build.example.com", "port": 22}],
    "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIpE5S3nEfaq9h6S6l5bSkF1H0R1mAEbvYMVg4Ccmi6G"],
    "login": {"user": "deploy", "key": "{{ssh_key}}"},
    "limits": {"idle_ms": 30000, "duration_ms": 300000}},
   {"do": "send", "command": {"text": "uptime"}},
   {"do": "receive", "capture": [{"source": {"from": "regex", "pattern": "load average: ([0-9.]{1,8})"},
                                  "into": {"kind": "temp", "name": "load", "secret": false}}]},
   {"do": "return", "relay": {"commands": [
     {"name": "restart", "text": "sudo systemctl restart", "params": [{"pattern": "(web|worker)[0-9]{0,2}"}]},
     {"name": "logs", "text": "journalctl -n 200 -u", "params": [{"pattern": "[a-z0-9-]{1,32}"}]}
   ]}}
 ]}
```

The `open` of a protocol connection:

| Member | Meaning |
| --- | --- |
| `login` | Required. `user` and one credential, each a template: `password`; `key` (SSH: an Ed25519 or ECDSA P-256/P-384 key in PKCS#8, or an unencrypted OpenSSH key; RSA in PKCS#8 or PKCS#1); `token` (an OAuth 2.0 bearer token for `xoauth2`, or the MQTT `token` mechanism); or `answers` (SSH keyboard-interactive: up to 8 `{"prompt": <regular expression the whole prompt must match>, "template"}`). Literals: `database` (PostgreSQL, MySQL), `client_id` (MQTT, 1 to 64 visible ASCII bytes; without it a random `credentials-...` one, so two connections never take over each other's session), `vhost` (AMQP, default `/`; AMQP 1.0: the `hostname` of its SASL init and `open`, default the destination's host) and `ehlo` (SMTP: the name in `EHLO`, a domain name or an address literal such as `[192.0.2.1]` or `[IPv6:2001:db8::1]`; a bare address such as `192.0.2.1` is refused, as RFC 5321 wants it bracketed; default `[127.0.0.1]`). `mechanism` is optional. The credential must be the one its mechanism uses. `user` may be empty for Redis and MQTT, and for AMQP 1.0 `external` (no authorization identity). |
| `mechanism` | SSH `password`, `publickey`, `keyboard-interactive`; PostgreSQL `scram-sha-256`; MySQL `caching-sha2-password`; SMTP `plain`, `login`, `xoauth2`; IMAP `login`, `plain`, `xoauth2`; POP3 `user` (default for a password), `apop`, `plain`, `login`, `xoauth2` (default for a token); FTP `user`; Redis `auth`; MQTT `password`, `token`; AMQP `plain`; AMQP 1.0 `plain` (default for a password), `scram-sha-256`, `xoauth2` (default for a token), `external` (default with no credential: the TLS client certificate of the open's `identity`, which it requires; `user` is then the authorization identity). Without it, the kind's default for the credential given. The node uses this mechanism or none: a server that does not offer it is refused, never answered with another. |
| `host_keys` | SSH only, required: 1 to 16 pinned host keys, `type base64` as in `known_hosts` (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `ssh-rsa` for an RSA key verified with `rsa-sha2-256/512` only). The node offers only the algorithms of the pinned keys and refuses a key that is not pinned before it sends any credential. |
| `tls` | SMTP, IMAP, POP3 and FTP: `implicit` (default; ports 465, 993, 995 and 990) or `starttls` (587 and 143; POP3 `STLS` on 110, RFC 2595; FTP `AUTH TLS` on 21, RFC 4217); AMQP 1.0 `implicit` (default, 5671) or `starttls`, the AMQP TLS protocol header on 5672 (section 5.2 of the standard: the server must answer with the same header and nothing else, then TLS starts). A server that does not offer STARTTLS, or sends anything after its go-ahead before the handshake, is refused. There is no plain mode: no kind sends a credential over a plain connection, so FTP and POP3 do not either, whatever the address. PostgreSQL and MySQL always ask for TLS (`SSLRequest`) before anything else and refuse a server that does not take it; Redis, MQTT and AMQP are TLS from the first byte; SSH encrypts itself. |
| `version` | MQTT only: `3.1.1` (default) or `5`. |
| `limits` | As for a WebSocket: idle, duration and bytes (both ways). Reaching one ends the connection. |

`send` takes `command`: `{"text": <template>, "params": [<template>, ...]}`, a command the
policy fixes (an SSH command line, an SQL statement with `$1`... (PostgreSQL) or `?` (MySQL)
for the parameters, an IMAP command without its tag, a Redis command name, or a verb: MQTT
`publish` (topic, payload) or `subscribe` (filter), AMQP `publish` (exchange, routing key,
body) or `get` (queue), AMQP 1.0 `send` (address, body) or `receive` (address)), and for MQTT `qos` 0 or 1. A `receive` after it captures from what
came back (`between`, `regex` or `all`). `run`, `await` and HTTP requests are refused. An MQTT
`subscribe` the policy sends stays subscribed for the rest of the connection.

`return` takes `relay`:

- `commands` (at most 32): the commands the caller may run by `name`, each a `text` the caller
  cannot change and `params`. A parameter is a `template` of the policy; the caller's value
  under a `pattern` (matched whole) and `max_len` (default and at most 64 KiB); or both, a
  `template` that reads the caller's value, checked by the `pattern`, as `$input`
  (`"level={{ $input }}"`). A parameter of the caller with no pattern is flagged
  `param_unpinned`. `columns` (PostgreSQL, MySQL) keeps only those columns of the rows.
  Members of some kinds: `channel` (SSH: `exec` by default, `sftp`, `direct-tcpip`,
  `tcpip-forward`), `qos` (MQTT, 0 or 1), `max_messages` (MQTT `subscribe`, AMQP `get`, AMQP
  1.0 `receive`: 1 to 256, default 16), `wait_ms` (MQTT `subscribe`, AMQP 1.0 `receive`: 1 to
  60,000, default 5,000), `settle` (AMQP 1.0: `settled`, `first` by default, or `second`) and
  `wildcard_bind` (SSH `tcpip-forward`: see remote forwarding below).
  The result of one command is at most 16 MiB of JSON, counted as it is written: a PostgreSQL
  NULL counts as its `null`. A PostgreSQL result has at most 1,664 columns (what PostgreSQL
  itself returns); a Redis reply at most 16 MiB on the wire, each element counted with its
  line and CRLF, and at most 1,048,576 elements, nested ones included.
- `mail` (SMTP only, and the only relay of SMTP): `senders` and `recipients`, 1 to 16 patterns
  each that the whole envelope addresses must match, `max_recipients` (default and at most 100)
  and `max_bytes` (default and at most 8 MiB).
- `frames` and `server`: a streaming call, as for a WebSocket. SSH: an interactive shell (no
  commands), or a forward (every command a `direct-tcpip` or `tcpip-forward` rule; the call
  names one). The
  caller's signed frames go to the shell or the forwarded connection within their rules; what
  comes back goes back with `server: true`, after the stream search. MQTT: `server: true` alone
  hands back the messages of the subscriptions the policy's `send` steps made, each as a text
  part `{"topic", "payload", "qos", "retain"}` after the reflection search of that message
  whole; MQTT takes no frames.

The caller sends `{"session": {"destination", "commands": [{"name", "params": [...]}],
"mail": [{"from", "to": [...], "data": <base64>}]}}`. Every command and message is checked
against its rule **before** anything is logged or the connection opens: an unknown name, a
parameter outside its pattern or length, the wrong number of parameters, a sender or
recipient outside the mail rule, or a message with a CR or LF outside a CRLF (SMTP smuggling)
fails the call. Each result comes back as `{"name", "status", "data", "stderr"}`; an error
stops the rest and is returned next to the results that completed.

What each kind does with them:

- **SSH** (own client on ring): key exchange `curve25519-sha256`, `ecdh-sha2-nistp256/384/521`
  with strict key exchange (Terrapin); ciphers `aes256-gcm`, `aes128-gcm` and
  `chacha20-poly1305` (only under strict key exchange). SHA-1, CBC, CTR with a MAC, `ssh-rsa`
  signatures, DSA and the finite-field groups are never offered. A rekey the server starts is
  carried out with the host key of the first exchange; another key ends the connection. A command line is the rule's text, then each parameter as one POSIX
  single-quoted word, so `x; rm -rf /` stays an argument. The result is the output, the error
  output and the exit status.
- **PostgreSQL**: TLS, then SCRAM-SHA-256 only. A server that asks for cleartext or MD5, says
  the sign-in succeeded before SCRAM proved it knows the password, sends a server signature
  that does not verify, or asks for fewer than 4096 (or more than 1,000,000) iterations is
  refused. Channel binding is not used: TLS already ties the connection to the destination's
  certificate. Queries go by the extended protocol with every parameter bound as text, never
  spliced into the SQL. The result is `{"columns", "rows", "tag"}` (values as text, `null` for
  NULL), or `{"error": {"code", "message"}}` with status 1.
- **SMTP** (submission): `EHLO` (with `login.ehlo`, or `[127.0.0.1]`: a server with a
  strict HELO check refuses `localhost`), then `AUTH` with the named mechanism, then
  `MAIL FROM`, `RCPT TO` and `DATA`, dot-stuffed. The result is the last reply and its code.
- **IMAP**: `CAPABILITY`, then `LOGIN` (refused if the server says `LOGINDISABLED`) or
  `AUTHENTICATE`; commands are tagged, each parameter a quoted string (a CR, LF or NUL is
  refused). The result is the whole response, literals included, and its completion (0 `OK`,
  1 `NO`, 2 `BAD`). Reading a code from a message is a fixed `send` (`UID FETCH ...
  BODY[TEXT]`) and a `receive` that captures it into a temp; it never goes back.
- **Redis**: `AUTH [user] password`, then each command as an array of bulk strings: the rule's
  text is literal words, each parameter one argument whatever bytes it holds. The reply comes
  back as JSON (an error as `{"error": ...}` with status 1).
- **MySQL**: the server's greeting must offer TLS; the node answers with an `SSLRequest` and
  nothing else before the handshake, and refuses a server without TLS, or bytes after the
  greeting before the handshake (injection), before writing anything. Then
  `caching_sha2_password` only: the scramble, and when the server asks for full
  authentication, the password over the verified TLS (never the server's RSA key exchange, and
  never on a plain connection). A switch to `mysql_native_password`, cleartext or any other
  plugin, a second switch, or a `LOCAL INFILE` request is refused; `CLIENT_LOCAL_FILES`,
  multi-statements and multi-results are never offered. Each command is a prepared statement
  (`COM_STMT_PREPARE`, `COM_STMT_EXECUTE` with every parameter bound as a string,
  `COM_STMT_CLOSE`), so a parameter is never SQL. The result is `{"columns", "rows"}` (values
  as text, `null` for NULL) or `{"columns": [], "rows": [], "affected", "insert_id"}`; an error
  is `{"error": {"code", "state", "message"}}` with status 1.
- **MQTT** (3.1.1 or 5) over TLS: `CONNECT` with a clean session, no will, keep-alive 60 s,
  the user and the password (or the token as the password); version 5 also states the most the
  node reads (16 MiB). `publish` and `subscribe` at QoS 0 or 1, never 2, never retained. A
  topic or filter of the caller never holds `+` or `#` (only the policy's may); a message on a
  topic no subscription matches, at QoS 2, or with a topic alias is refused. A `subscribe` of
  the caller subscribes, collects up to `max_messages` within `wait_ms`, unsubscribes, and
  returns the messages as `[{"topic", "payload", "qos", "retain"}]` (`payload` as text, or
  `{"base64"}` when it is not UTF-8); a `publish` returns `{"reason"}`.
- **AMQP 0-9-1** over TLS: `PLAIN` only (a server that does not offer it, or that asks for
  more with `connection.secure`, is refused before or instead of answering), heartbeats off,
  frames of at most 128 KiB. Channel 1 in confirm mode: each `publish` is mandatory and waits
  for its confirmation (`{"confirmed": true}`; a returned message is `{"error": {"code",
  "message"}}` with status 1). `get` takes up to `max_messages` with `basic.get`,
  acknowledging each, as `[{"exchange", "routing_key", "redelivered", "payload"}]`. The
  exchange, routing key and queue of a caller's command are templates of the policy, never the
  caller's.
- **AMQP 1.0** (OASIS AMQP 1.0, ISO/IEC 19464) over TLS from the first byte, or after the AMQP
  TLS header (`tls: "starttls"`); there is no plain mode. Then the SASL header and the named
  mechanism only: a broker that does not offer it, answers the SASL header with another layer
  (no sign-in), or sends a challenge to a mechanism that has none is refused before anything
  secret is written, and SCRAM-SHA-256 must prove the broker knows the password (in a
  challenge or the outcome's additional data) before the outcome is taken. One connection
  (`max-frame-size` 64 KiB: a larger frame is refused, and the node writes none larger than the
  broker's), channel 0 only, one session (a window of 1024 transfers), one link at a time.
  `send` attaches a sending link to the address, waits for credit, and transfers the body as
  one `data` section; unless `settled`, it waits for the broker's outcome:
  `{"outcome": "accepted"}`, or `rejected`, `released` or `modified` with status 1 (a
  rejection's `error` as `{"condition", "description"}`, with the user name and the secret
  scrubbed); `settled` returns `{"settled": true}` (at most once). `receive` attaches a
  receiving link, gives credit for `max_messages`, takes what comes within `wait_ms`, and
  detaches; each message as `{"payload", "subject", "message_id", "content_type",
  "delivery_count"}` (`payload` as text, `{"base64"}`, or the JSON of an `amqp-value`).
  `settle`: `settled` (sent settled, at most once), `first` (the node accepts and settles each
  delivery; the broker settles first on a send), `second` (the receiver settles only after the
  sender did). A broker that changes the settle mode the node asked for, settles otherwise than
  the mode, sends more deliveries than the credit, overruns the session window, uses another
  channel or link, or sends a performative the standard does not define is refused. Values are
  decoded within bounds: 16 levels deep, 16,384 values a frame or message, a descriptor a
  `ulong` or a symbol of at most 256 bytes. A message is at most 1 MiB (announced as
  `max-message-size`), and the messages of a result together within the result limit. The
  address of each command is a template of the policy, never the caller's.
- **POP3** (RFC 1939): `CAPA`, then the named mechanism and no other: `USER`/`PASS` (refused
  when `CAPA` answers without `USER`), `APOP` (MD5 over the greeting's timestamp and the
  password; refused without a timestamp, flagged `weak_mechanism`), or `AUTH` (RFC 5034) with
  `PLAIN`, `LOGIN` or `XOAUTH2`, which `CAPA` must list under `SASL`. Commands are `STAT`,
  `LIST` and `UIDL` (no parameter or a message number), `RETR`, `DELE` (a message number),
  `TOP` (a message number and a line count), `NOOP` and `RSET`; a parameter is 1 to 10
  digits, nothing else. The result is the status line (with the user name and the password
  replaced by `[redacted]` if the server echoes them) and, for a multi-line answer, the lines
  dot-unstuffed, at most the connection's byte limit; status 0 for `+OK`, 1 for `-ERR`. A
  status line is at most 4 KiB, a line of a message 64 KiB.
- **FTP** over TLS (RFC 959, 4217): implicit or `AUTH TLS`, then `USER`/`PASS`, `PBSZ 0`,
  `PROT P` (a server that refuses private data connections is refused before any is opened),
  `TYPE I`, `FEAT`. The commands are verbs, each parameter a path: `list` (a directory: `MLSD`
  when `FEAT` lists `MLST`, else `NLST`; `/` allowed), `retrieve` (`RETR`), `store` (the path,
  the bytes: `STOR`), `delete` (`DELE`), `mkdir` (`MKD`) and `rename` (from, to: `RNFR`,
  `RNTO`). Data connections are passive only (`EPSV`, then `PASV`), never active (`PORT`):
  each goes to the address the control connection reached, whatever address a `PASV` reply
  names (only its port is used, so the classic FTP bounce has nothing to steer, and a server
  behind NAT that names its private address works), to a port of at least 1024 (when the
  `EPSV` port cannot be reached, the node asks again with `PASV` for the rest of the session;
  a firewall that drops rather than rejects that port costs the first transfer the whole
  connect timeout, once, which a short `time` limit may not leave room for), over TLS to the same name, resuming the control connection's TLS session (RFC
  4217 section 10, which servers that require it check), and must end with a TLS
  `close_notify`: a cut is an error, never the end of a file. A path is absolute UTF-8 of at
  most 4096 bytes with no control byte (so no CR, LF or NUL), DEL or `0xFF`, and no empty,
  `.` or `..` segment, checked as for SFTP. The result of `retrieve` is the file; of `list`
  the entries as `[{"name", "type", "size", "modify"}]` (MLSD facts; `name_base64` for a name
  that is not UTF-8; at most 10,000 entries, lines of at most 8 KiB, without `.` and `..`);
  of the others `{"code", "text"}` with the user name and password scrubbed, status 1 when
  the code is not a completion. A reply is at most 256 lines of 4 KiB.
- **SFTP** (SSH, `channel: "sftp"`, version 3): `read` (the path) returns the whole file;
  `write` (the path, the bytes) creates or truncates it; `list` (a directory, `/` allowed)
  returns `[{"name", "type", "size", "mode", "mtime"}]` (at most 10,000 entries, without `.`
  and `..`; a link is listed as `link`, never followed); `stat` (the path, not a link) returns the same
  object from `LSTAT`; `rename` (from, to) moves a file or directory to a name that does not
  exist; `delete` (a regular file), `mkdir` (an absent path) and `rmdir` (a directory) return
  nothing. Each path is checked as for `read`, and no operation acts through a link.
 A path is absolute with no empty, `.`
  or `..` segment, no trailing `/`, backslash or NUL, checked when the policy is signed (a
  literal path), before anything is logged (the caller's value) and again before it is sent.
  The node follows no symbolic link: the server's canonical form of the path (`REALPATH`), or
  of its directory for a write, must be the path itself, and the file (`LSTAT`, which does not
  follow links) must be a regular file, or absent for a write. A race on the server between
  that check and the open remains (see the threat model).
- **Forwarding** (SSH, `channel: "direct-tcpip"`): the rule's `text` is the `host:port` the
  server connects to, fixed by the policy, with no parameters; the caller names the rule, never
  a destination. The node opens one `direct-tcpip` channel on a streaming call and relays the
  caller's signed frames to it and the bytes back through the stream search. The summary flags
  each forward rule with its destination.
- **Remote forwarding** (SSH, `channel: "tcpip-forward"`, RFC 4254 section 7.1): the rule's
  `text` is the `address:port` the server listens on, a literal of the policy with a port from
  1 to 65535 (never 0, a port the server would choose) and no parameters; the caller names the
  rule, never a bind. A bind on every address of the server (`*`, `0.0.0.0`, `::`) is refused
  unless the rule says `wildcard_bind: true`; the summary flags it `wildcard_bind`, and every
  remote forward `remote_forward`. On a streaming call the node asks the server to listen there
  and takes one `forwarded-tcpip` channel, for exactly that address and port, while no other
  channel is open; any other channel the server opens is refused (administratively
  prohibited), and more than 16 refused opens end the connection. The forwarded connection is
  the call's relay: the node opens no socket or listener of its own, so the caller's stream is
  the local end. The caller is handed `{"forwarded": {"originator", "port"}}` as a text part,
  its signed frames go to the connection (a frame before it arrives is refused), and the bytes
  come back through the stream search. It takes a live slot of its own (refused as a resource
  shortage when the caller, the owner or the node holds as many as it may), the forward is
  cancelled (`cancel-tcpip-forward`) when the call ends, and a hand-over ends it as it ends any
  relay.

**Servers the node cannot sign in to**, by design; each refusal names the cause and the fix:

| Server | Why | What to change |
| --- | --- | --- |
| MariaDB (RDS MariaDB included), MySQL 5.7, Aurora MySQL 2, a MySQL 8 account made with `mysql_native_password` or `sha256_password` | Only `caching_sha2_password` is offered. What sets `mysql_native_password` apart is the server side: it stores `SHA1(SHA1(password))`, which is enough to sign in without the password, so a leaked `mysql.user` table is a set of working credentials, and it rests on SHA-1; `caching_sha2_password` stores a salted SHA-256 iterated 5000 times, which is not password-equivalent. (On the wire both exchanges allow offline guessing from a captured nonce and reply; the node sends either only inside verified TLS.) MariaDB has no `caching_sha2_password` (its `client_ed25519` is not offered yet) | MySQL 8: `ALTER USER ... IDENTIFIED WITH caching_sha2_password BY '...'` |
| PostgreSQL with the password stored as `md5` (the default before 14), pgbouncer with `auth_type=md5`, or `password` in `pg_hba.conf` | Only SCRAM-SHA-256 | `password_encryption = 'scram-sha-256'`, then set the password again; `scram-sha-256` in `pg_hba.conf` or pgbouncer |
| TLS 1.0 or 1.1 only; TLS 1.2 without ECDHE and AEAD (for example Windows Server 2008 R2 or 2012 R2 with an RSA certificate, unpatched or without those suites enabled: the `ECDHE_RSA` GCM suites came to them in a 2015 cipher-suite update, and whether they are offered depends on the configured suite order; IIS, on-premises Exchange IMAP and SMTP); certificates signed with SHA-1 | rustls offers TLS 1.2 and 1.3 with ECDHE and AES-GCM or ChaCha20-Poly1305 only | Enable an `ECDHE_RSA_..._GCM` suite or TLS 1.3, or put a current TLS terminator in front |

Every result is redacted and searched for secrets before it goes back, in the form the server
sent it (a value in a row, a bulk string) and as JSON, and across results. A protocol
connection takes a slot like a WebSocket (a caller holds at most 4 at once, an owner 16, a
node 256), and the node logs its `use` and its `closed` entry, with the commands and bytes
each way.

```json
{"name": "orders",
 "steps": [
   {"do": "open", "connection": "postgres",
    "destinations": [{"host": "db.example.com", "port": 5432}],
    "login": {"user": "reporting", "password": "{{db_password}}", "database": "shop"}},
   {"do": "return", "relay": {"commands": [
     {"name": "order", "text": "SELECT id, status, total FROM orders WHERE id = $1",
      "params": [{"pattern": "[0-9]{1,12}"}], "columns": ["id", "status", "total"]}
   ]}}
 ]}
```

```json
{"name": "notify",
 "steps": [
   {"do": "open", "connection": "smtp", "tls": "starttls",
    "destinations": [{"host": "smtp.example.com", "port": 587}],
    "login": {"user": "alerts@example.com", "password": "{{smtp_password}}"}},
   {"do": "return", "relay": {"mail": {"senders": ["alerts@example\\.com"],
                                       "recipients": ["[a-z0-9.]{1,64}@example\\.com"],
                                       "max_recipients": 5, "max_bytes": 262144}}}
 ]}
```

```json
{"name": "inbox_code",
 "steps": [
   {"do": "open", "connection": "imap",
    "destinations": [{"host": "imap.example.com", "port": 993}],
    "login": {"user": "me@example.com", "token": "{{access_token}}", "mechanism": "xoauth2"}},
   {"do": "send", "command": {"text": "SELECT INBOX"}},
   {"do": "send", "command": {"text": "UID SEARCH UNSEEN FROM", "params": ["no-reply@example.com"]}},
   {"do": "receive", "capture": [{"source": {"from": "regex", "pattern": "\\* SEARCH ([0-9]{1,10})"},
                                  "into": {"kind": "temp", "name": "uid", "secret": false}}]},
   {"do": "send", "command": {"text": "UID FETCH {{uid}} BODY.PEEK[TEXT]"}},
   {"do": "receive", "capture": [{"source": {"from": "regex", "pattern": "code: ([0-9]{6})"},
                                  "into": {"kind": "field", "name": "last_code"}}]},
   {"do": "return", "relay": {"commands": [{"name": "noop", "text": "NOOP"}]}}
 ]}
```

```json
{"name": "cache",
 "steps": [
   {"do": "open", "connection": "redis",
    "destinations": [{"host": "cache.example.com", "port": 6380}],
    "login": {"user": "reader", "password": "{{redis_password}}"}},
   {"do": "return", "relay": {"commands": [
     {"name": "get", "text": "GET", "params": [{"pattern": "session:[0-9a-f]{32}"}]}
   ]}}
 ]}
```

```json
{"name": "orders_mysql",
 "steps": [
   {"do": "open", "connection": "mysql",
    "destinations": [{"host": "db.example.com", "port": 3306}],
    "login": {"user": "reporting", "password": "{{db_password}}", "database": "shop"}},
   {"do": "return", "relay": {"commands": [
     {"name": "order", "text": "SELECT id, status FROM orders WHERE id = ?",
      "params": [{"pattern": "[0-9]{1,12}"}], "columns": ["id", "status"]}
   ]}}
 ]}
```

```json
{"name": "sensors",
 "steps": [
   {"do": "open", "connection": "mqtt", "version": "5",
    "destinations": [{"host": "broker.example.com", "port": 8883}],
    "login": {"user": "device-7", "password": "{{mqtt_password}}", "client_id": "node-7"}},
   {"do": "return", "relay": {"commands": [
     {"name": "set", "text": "publish", "qos": 1,
      "params": [{"template": "devices/7/set"},
                 {"pattern": "[0-9]{1,3}", "template": "level={{ $input }}"}]},
     {"name": "read", "text": "subscribe", "max_messages": 8, "wait_ms": 2000,
      "params": [{"pattern": "sensors/[a-z0-9]{1,16}"}]}
   ]}}
 ]}
```

```json
{"name": "watch",
 "steps": [
   {"do": "open", "connection": "mqtt",
    "destinations": [{"host": "broker.example.com", "port": 8883}],
    "login": {"user": "device-7", "password": "{{mqtt_password}}"},
    "limits": {"idle_ms": 60000}},
   {"do": "send", "command": {"text": "subscribe", "params": ["sensors/+"]}},
   {"do": "return", "relay": {"server": true}}
 ]}
```

```json
{"name": "queue",
 "steps": [
   {"do": "open", "connection": "amqp",
    "destinations": [{"host": "mq.example.com", "port": 5671}],
    "login": {"user": "app", "password": "{{amqp_password}}", "vhost": "shop"}},
   {"do": "return", "relay": {"commands": [
     {"name": "new", "text": "publish",
      "params": [{"template": "orders"}, {"template": "new"},
                 {"pattern": "[0-9]{1,9}", "template": "order:{{ $input }}"}]},
     {"name": "next", "text": "get", "max_messages": 4, "params": [{"template": "replies"}]}
   ]}}
 ]}
```

```json
{"name": "reports",
 "steps": [
   {"do": "open", "connection": "ssh",
    "destinations": [{"host": "files.example.com", "port": 22}],
    "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIpE5S3nEfaq9h6S6l5bSkF1H0R1mAEbvYMVg4Ccmi6G"],
    "login": {"user": "reports", "key": "{{ssh_key}}"}},
   {"do": "return", "relay": {"commands": [
     {"name": "report", "text": "read", "channel": "sftp",
      "params": [{"pattern": "/srv/reports/[a-z0-9_-]{1,32}\\.csv"}]},
     {"name": "upload", "text": "write", "channel": "sftp",
      "params": [{"pattern": "[a-z0-9_-]{1,32}", "template": "/srv/inbox/{{ $input }}.txt"},
                 {"max_len": 65536}]}
   ]}}
 ]}
```

```json
{"name": "tunnel",
 "steps": [
   {"do": "open", "connection": "ssh",
    "destinations": [{"host": "bastion.example.com", "port": 22}],
    "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIpE5S3nEfaq9h6S6l5bSkF1H0R1mAEbvYMVg4Ccmi6G"],
    "login": {"user": "tunnel", "key": "{{ssh_key}}"},
    "limits": {"idle_ms": 60000, "duration_ms": 900000}},
   {"do": "return", "relay": {"server": true,
     "frames": [{"kind": "binary"}],
     "commands": [{"name": "db", "text": "db.internal:5432", "channel": "direct-tcpip"}]}}
 ]}
```

```json
{"name": "callback",
 "steps": [
   {"do": "open", "connection": "ssh",
    "destinations": [{"host": "bastion.example.com", "port": 22}],
    "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIpE5S3nEfaq9h6S6l5bSkF1H0R1mAEbvYMVg4Ccmi6G"],
    "login": {"user": "tunnel", "key": "{{ssh_key}}"},
    "limits": {"idle_ms": 60000, "duration_ms": 900000}},
   {"do": "return", "relay": {"server": true,
     "frames": [{"kind": "binary"}],
     "commands": [{"name": "hook", "text": "127.0.0.1:9000", "channel": "tcpip-forward"}]}}
 ]}
```

```json
{"name": "jobs",
 "steps": [
   {"do": "open", "connection": "amqp1",
    "destinations": [{"host": "bus.example.com", "port": 5671}],
    "login": {"user": "app", "password": "{{amqp_password}}", "mechanism": "scram-sha-256"}},
   {"do": "return", "relay": {"commands": [
     {"name": "submit", "text": "send", "settle": "second",
      "params": [{"template": "jobs"}, {"pattern": "[0-9]{1,9}", "template": "job:{{ $input }}"}]},
     {"name": "results", "text": "receive", "max_messages": 8, "wait_ms": 2000,
      "params": [{"template": "results"}]}
   ]}}
 ]}
```

### `receive` and captures

```json
{"do": "receive", "capture": [{"source": {"from": "json", "pointer": "/access_token"},
                               "into": {"kind": "field", "name": "access_token"},
                               "optional": false}]}
```

On TLS, `receive` also takes `until`: `{"do": "receive", "until": ["a1 OK", "a1 NO"]}`.

| `source` | Reads |
| --- | --- |
| `{"from": "status"}` | The status code. |
| `{"from": "header", "name": "X-Request-Id"}` | A response header. |
| `{"from": "header_param", "name": "WWW-Authenticate", "param": "nonce", "scheme": "Digest"}` | A parameter of an authentication challenge. |
| `{"from": "cookie", "name": "session"}` | A `Set-Cookie` value. |
| `{"from": "json", "pointer": "/data/token"}` | A JSON pointer (RFC 6901). Strings come unescaped, numbers as written. |
| `{"from": "between", "start": "token=", "end": "&"}` | The bytes between two delimiters. |
| `{"from": "html", "selector": "input[name=_csrf]", "attribute": "value"}` | The first element of an HTML body that the selector matches: the value of `attribute` (entities decoded), or without it the element's text up to its end tag. The selector is one compound selector of at most 256 bytes: an optional tag (or `*`), then any of `#id`, `.class`, `[attr]`, `[attr=value]`, `[attr="value"]`; no combinators. The contents of raw-text elements (script, style, title, textarea and the like) are text, not tags. |
| `{"from": "regex", "pattern": "sid=([a-z0-9]+)", "group": 1}` | A group of the first match of a regular expression of at most 256 bytes: group 1 when the pattern has a group, else the whole match, unless `group` says otherwise (it must exist). Linear time (the `regex` crate: no backreferences or look-around), ASCII classes, matched on bytes; the compiled program is at most 256 KiB and its cache 1 MiB. |
| `{"from": "all"}` | The whole body. |

On TLS only `between`, `regex` and `all` apply. `html` and `regex` read at most 2 MiB
(`extract::MAX_SCAN`); a longer body fails the capture. A value with two parts, such as
`key,value`, is split either by two `regex` captures or by one capture and
`between(v, "", ",")` / `between(v, ",", "")` in the templates that read it.

| `into` | Effect |
| --- | --- |
| `{"kind": "field", "name": "..."}` | Replaces a **secret** field, from the response of a **fixed** request or a TLS read only. The node logs an `update` and returns a new record one generation later, even if a later step fails. A captured value that holds another secret field is refused. |
| `{"kind": "temp", "name": "...", "secret": true}` | A temporary value later steps of the same operation may read (a session cookie, a challenge nonce). At most 1 MiB of temporaries per operation. |

A captured value is at most 64 KiB. Captured secrets are replaced by `[redacted]` in what the
caller receives.

### `compute`

```json
{"do": "compute", "into": "signature", "template": "{{ hex(hmac_sha256(secret, $unix + $nonce)) }}"}
```

Renders a template once into a new name later steps read like a temporary value. The name
is new (no field, temporary or other computed value has it) and is read only after the step.
For the analysis the name has **exactly the properties of its template** (tainted,
controlled, caller-chosen, secret key, guessable), so writing a value through `compute` is
the same as writing its template inline: every rule below applies across steps. With no
connection, `compute` reads what the `return` template reads (`$input` included); with a
connection, the clock and `$nonce`.

### `run`

```json
{"name": "login",
 "steps": [
   {"do": "open", "connection": "https",
    "destinations": [{"host": "login.example.com", "port": 443}]},
   {"do": "run",
    "module": {"url": "https://login.example.com/static/enc.wasm",
               "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
    "entry": "encrypt", "inputs": ["{{password}}", "{{ $unix }}"], "into": "enc"},
   {"do": "send",
    "request": {"from": "fixed", "method": "POST", "path": "/login"},
    "inject": [{"target": {"kind": "body"}, "template": "pw={{ b64url(enc) }}"}]},
   {"do": "return"}
 ]}
```

Runs code that must compute on secret bytes (a site's own JavaScript or WebAssembly that
encrypts or packages a password before the login call) in the sandbox of layer 3
(`docs/design.md`, section 8e; the runtime and its measurements are in
[`docs/sandbox.md`](sandbox.md)). The code is never the caller's or an agent's:

| `module` | The code |
| --- | --- |
| `{"url": "https://host[:port]/path", "sha256": "<64 hex>"}` | Fetched by the node with `GET` from the destination's own origin, over the operation's connection, as a logged request. The host and port must be one of the connection's destinations (concrete or matched by a `*.` pattern). `sha256` (optional) pins the bytes; without it the summary flags `run_unpinned`, since the site may change the code at any time. A status other than 200, a module over 8 MiB or a pin mismatch stops the operation (`ModuleRefused`) before any later request. |
| `{"library": "lenprefix8"}` | A reviewed module compiled into the node (and so into its measurement, PCR2). `destination` names where its output may go; it may be left out when the connection has one concrete destination. An optional `sha256` pins the library's bytes: a node whose library differs refuses the step (`ModuleRefused`). |
| `{"library": "js"}` with `script` | The reviewed JavaScript engine module (boa compiled to WebAssembly, `docs/sandbox.md`, JavaScript) runs the script the step names; see below. |

| Member | Meaning |
| --- | --- |
| `entry` | The exported function `() -> ()` to call (a token). |
| `inputs` | 0 to 16 templates, rendered like a `compute` (fields, temporaries, the clock and `$nonce`; no request variable): secrets may go in. |
| `into` | A new token name for the output; never a field. |
| `destination` | For a library only: the destination its output may go to. |
| `script` | For the library `js` only: `{"url": "https://host[:port]/path", "sha256": "<64 hex>"}`, both required. |
| `limits` | Optional bounds lower than the node's: `fuel` (1 to 10⁹), `memory` (bytes, 1 to 67,108,864), `time_ms` (1 to 5,000; checked at every host call and when the run ends, so between two host calls only `fuel` bounds the run: set `fuel` too when `time_ms` is small), `source` (the script's largest size in bytes, 1 to 262,144; only with a `script`). A bound left out is the node's. |

A site's JavaScript runs on the engine module:

```json
{"do": "run",
 "module": {"library": "js"},
 "script": {"url": "https://login.example.com/static/sign.js",
            "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"},
 "entry": "sign", "inputs": ["{{password}}", "{{ $unix }}"], "into": "sig",
 "limits": {"fuel": 200000000, "time_ms": 1000}}
```

The node fetches the script with `GET` from the destination's own origin, as a logged request
(the URL's host and port must be one of the connection's destinations), and refuses it
(`ModuleRefused`) when the status is not 200, it is larger than `limits.source` (at most
256 KiB), or its SHA-256 is not the pin: the engine only ever runs the source the owner
signed. The script runs once; then the function named by `entry` is called with the inputs
(at most 14) as `Uint8Array`s, and what it returns is the output: a `Uint8Array`, an
`ArrayBuffer`, a string (as UTF-8), or a promise of one. An exception or any other value is
`Sandbox` `Trap`. The script finds ECMAScript (typed arrays, `BigInt`, `JSON`, promises) and
`TextEncoder`, `TextDecoder`, `atob`, `btoa`; it finds no `Date`, no `Math.random`, no timers
and no I/O (no `fetch`, no `import`): the time and random bytes come in as inputs. The output
is confined to the script's origin exactly like a module's, and `destination` is refused.

The module sees only its inputs: it imports at most `input_count`, `input_len`,
`input_read` and `output` of the module `credentials` (no WASI, no clock, no randomness
unless an input carries it, no I/O), exports its memory as `memory`, and runs under a fuel
limit (10⁹ units, 1.25 s measured), a memory limit (64 MiB) and a time limit (5 s), with at
most 64 KiB of output; `limits` may lower each. A failure is `Sandbox` with a fixed reason
(`Fuel`, `Memory`, `Time`, `Trap`, `Import`, ...): nothing the module computed reaches an
error.

The output is **confined to the module's origin** (the URL's host and port, or a library's
`destination`). When the policy is signed:

- `run` needs an HTTPS connection; an operation with no connection or a TLS stream cannot
  have one (its output could only go back to the caller or to a stream the caller drives).
- the output, every `compute` that reads it, and every temporary value captured from the
  response of a request that carried it, may only be injected into a `send` whose request the
  policy **fixes** to that origin: not a request of the caller (the caller would choose the
  path, for example an endpoint that echoes), not another destination, not `return`;
- every `run` of an operation has the same origin.

At run time the output is also searched for in every response, like a rendered secret: a
response that echoes it is refused (`Reflection`). The log records the request as for any
`send` (method, host, path, the SHA-256 and length of the body, sealed to the owner), never
the output.

### `await`

The operation waits for the owner. The node keeps it, with every value it holds, in its
memory under a random id and hands the caller a pending reply instead of a result
([Operations that wait](#operations-that-wait)); the caller resumes it with the id.

```json
{"do": "await", "challenge": {"kind": "sms", "hint": "The code your bank texts you",
                              "into": "otp", "pattern": "[0-9]{6}", "timeout_ms": 120000}}
```

A **code** (`sms`, `email`, `app`, `3ds`) comes from a device of the owner, signed and sealed
to the node; never from the caller. It goes into the secret temporary value `into` (a new
token), which later steps read like a captured secret and which is redacted from what goes
back. `pattern` is a regular expression the whole code must match (by default
`[0-9A-Za-z-]{1,64}`); a code is 1 to 256 bytes.

```json
{"do": "await", "challenge": {"kind": "external", "hint": "Approve the payment in your bank's app",
  "poll": {"send": {"request": {"from": "fixed", "method": "GET", "path": "/v1/status"},
                    "inject": [{"target": {"kind": "header", "name": "Authorization"},
                                "template": "Bearer {{token}}"}]},
           "success": {"source": {"from": "json", "pointer": "/state"}, "one_of": ["approved"]},
           "failure": {"source": {"from": "json", "pointer": "/state"}, "one_of": ["declined", "expired"]},
           "every_ms": 3000}}}
```

An **external** challenge carries no code: the site waits for the owner in another app. Each
time the caller resumes, and no sooner than `every_ms` (1 second to the timeout) after the
last poll, the node sends the fixed request of `poll` (checked like any `send`; it is logged
like any request) and reads its response: `success` lets the operation go on, with that
response as the last one, `failure` fails it (`challenge_failed`), anything else keeps it
waiting. A condition reads one capture source (not `all`) and compares it with 1 to 16
values of at most 256 bytes, exactly.

| Member | Meaning |
| --- | --- |
| `kind` | `sms`, `email`, `app`, `3ds` (a code) or `external`. |
| `hint` | What the owner is told: 1 to 256 bytes without control characters, written by the owner in the policy. The caller writes no part of it. |
| `into`, `pattern` | Codes only. |
| `poll` | `external` only, required. |
| `timeout_ms` | How long the operation waits: 1000 to 300000 (the default, five minutes). |

**On TLS** an operation waits only before its connection opens:

```json
{"name": "login",
 "steps": [
   {"do": "open", "connection": "tls", "destinations": [{"host": "mail.example.com", "port": 993}]},
   {"do": "await", "challenge": {"kind": "app", "hint": "The code of your authenticator", "into": "otp"}},
   {"do": "send", "template": "a1 LOGIN alice {{password}}{{otp}}\r\n"},
   {"do": "receive", "until": ["\r\n"]},
   {"do": "return", "relay": {"sends": ["a[0-9]{1,4} NOOP\\r\\n"]}}
 ]}
```

The `await` steps of a TLS operation come directly after `open`, before any other step, and
wait for a code (`external` polls over HTTPS and is refused). The node connects only once the
last of them is answered: until then nothing is logged as a stream, no template is rendered,
no client certificate is read and no connection is open. The caller's exchanges are checked
against the relay when it calls; the node keeps them with the waiting operation and runs
them, as signed, after the steps once it goes on (a resume carries none). An `await` after
anything that touches the connection is refused when the policy is signed: the operation
would hold an open connection while it waits, and closing it and connecting again on resume
would send the steps before the `await` (the password) a second time, to a server whose
challenge was for the first connection. An operation that needs the owner's approval
(`"approval": true`) waits before it connects too, on TLS as on HTTPS.

### `return`

#### HTTPS: the response projection

```json
{"do": "return", "response": {"headers": ["ETag", "Location"],
                              "body": {"json": ["/id", "/items/*/name"]}}}
```

The status always goes back. A header goes back only when it is listed (at most 32, case does
not matter), and the body only as `body` says:

| `body` | What goes back |
| --- | --- |
| absent | nothing |
| `"all"` | the whole body (the summary flags it) |
| `{"json": [pointers]}` | a JSON object from each pointer to the JSON text of its value, numbers as written; a `*` token stands for every element of an array (`/items/*/id` gives an array of ids). A pointer that reaches nothing is left out. A body that is not JSON fails the call. At most 32 pointers. |
| `"stream"` | the whole body, handed on as it arrives when the caller asks for a stream (server-sent events, chunked bodies); a plain call gets it whole, as with `"all"` (the summary flags it the same way). The `send` must be the step just before `return`, and not gRPC. |

`trailers` lists the trailer fields that go back (at most 32, case does not matter), such as
`grpc-status`. `{"do": "return"}` alone returns the status only. Whatever goes back is still
redacted and searched for secrets.

A streamed body is searched as it passes: the node holds back the last bytes of what it
has read (one less than the longest form of a secret it searches for, and more where the body
is full of escapes), so a secret split across chunks, in any form the search knows (raw, Base64
in both alphabets, hex in both cases, each under up to three layers of percent, JSON and HTML
escapes), is found before any byte of it leaves. A secret found mid-stream ends the stream; what was already
handed on held none of it. A captured secret in a streamed body ends it too, since it cannot be
redacted in place. The status and the listed headers go first, the body in parts, then the
listed trailers.

#### TLS: the relay

```json
{"do": "return", "relay": {"sends": ["a[0-9]{1,4} (NOOP|LOGOUT)\\r\\n", "a[0-9]{1,4} FETCH [0-9]+ BODY\\[\\]\\r\\n"]}}
```

After the steps, the caller's exchanges (at most 64, each a send and the delimiters to read
until) run on the connection when **every** send matches one of 1 to 16 patterns **whole**
(linear-time regular expressions of at most 256 bytes; `.` does not match a line end). The
sends are checked before anything is logged or the connection opens. Without `relay`, a
call with exchanges is refused. Every read is redacted and searched before it is returned;
an error stops the exchanges and is returned next to the reads that completed, except a
reflection: when a secret is found in any read of the call (or in the bytes of a read that
failed), no read goes back.

A caller's delimiter ends a read only where no secret the reply may echo overlaps it, in any
form the reflection search knows; a match over a secret is skipped and the read goes on, so
where a read ends tells nothing of the secret. To decide, the node may read past a match while
the bytes after it could still complete a secret (up to the longest form less one byte, the end
of the connection or the read timeout); those bytes start the next read. Delimiters that touch
no secret (`
`, `a1 OK`) end reads as before.

#### WebSocket: the relay

```json
{"do": "return", "relay": {"frames": [{"kind": "binary", "shape": {"raw": {"max_len": 256, "pattern": "[0-9a-f]{2,256}"}},
                                       "template": "{{ hexdecode($input) }}"}],
                           "server": false}}
```

See [WebSocket](#websocket). A server message is searched as a whole, with the end of the
one before it, so a secret split across two messages is found too.

#### Browser: the outcome

`{"do": "return"}`: the outcome and the final origin of the page (see
[Browser fills](#browser-fills)); nothing of the page, and no relay.

#### No connection: the output

```json
{"do": "return", "template": "{{ k256_sign_recoverable(key, keccak256($input)) }}"}
```

The output of the template goes back to the caller. A template whose output could hand a
secret back is refused when the policy is signed.

### Input schemas

An operation with no connection that reads `$input` declares what the input may be; the
node checks it before it opens the record, and the templates read the checked input. At most
1 MiB.

```json
{"name": "sign-token",
 "input": {"json": {"members": [
   {"pointer": "/aud", "type": "string", "equals": "https://api.example.com"},
   {"pointer": "/scope", "one_of": ["read", "write"]},
   {"pointer": "/amount", "type": "number", "min": "1", "max": "100000"},
   {"pointer": "/note", "optional": true},
   {"pointer": "/iat", "set": "unix"},
   {"pointer": "/exp", "set": "unix", "offset": 300}
 ]}},
 "steps": [{"do": "return", "template": "{{ b64urlraw(hmac_sha256(key, $input)) }}"}]}
```

| Schema | Input |
| --- | --- |
| `{"raw": {"max_len": 64, "pattern": "[a-z0-9]+"}}` | Bytes; both members optional. `{"raw": {}}` is any bytes, and the summary flags it. |
| `{"json": {"members": [...]}}` | A JSON value. The schema is **closed**: a member that is not declared (and not under a declared member without rules) is refused, and so are duplicate keys. The checked value is written back compactly; numbers keep their digits. |
| `{"rlp": {"prefix": "02", "items": [...]}}` | Optional prefix bytes (hex), then one canonical RLP value. Closed like JSON: every item is declared. |

A JSON member has a `pointer` (RFC 6901, empty for the whole value) and optionally `optional`,
`type` (`string`, `number`, `boolean`, `null`, `object`, `array`), `equals`, `one_of`,
`pattern`, `min`, `max` (as for query values: they read the text of a string, or a number,
`true`, `false` or `null` as written), or `set` (`unix` or `unix_ms`) with an `offset`: the node
writes its clock there, whatever the caller sent. An RLP item has a `pointer` of list indexes
(`/3`, `/8/0`; each below 65536), `optional`, `equals` or `one_of` in hex, and `min` and `max` read as a
big-endian unsigned integer (no leading zero byte; the empty string is 0). At most 64 members
or items, 32 levels deep.

EIP-712 typed data can be bounded with a JSON schema today, but no template function hashes it
yet; an `eip712` schema and hash are next.

### Loops and branches

```text
{"do": "repeat", "times": 2, "until": {"name": "status", "none_of": ["401"]}, "steps": [ ... ]}
{"do": "if", "when": {"name": "status", "one_of": ["401"]}, "then": [ ... ], "else": [ ... ]}
```

`repeat` runs its `steps`, then tests `until`; it ends when the test holds or after `times`
runs (1 to 8, fixed by the signed policy). Without `until` the steps run exactly `times`
times. `if` runs `then` when its test holds and `else` otherwise. A test reads one name and
holds when its value is one of `one_of`, or when it has a value that is none of `none_of`
(exactly one of the two, 1 to 16 values of at most 256 bytes, compared exactly). A name with
no value (an optional capture that found nothing) never makes a test hold.

A server that answers a stale nonce with `401` and a fresh one, retried once:

```json
{"name": "post", "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "send", "request": {"from": "fixed", "method": "GET", "path": "/nonce"}},
  {"do": "receive", "capture": [{"source": {"from": "header", "name": "Replay-Nonce"},
                                 "into": {"kind": "temp", "name": "nonce", "secret": false}}]},
  {"do": "repeat", "times": 2, "until": {"name": "status", "none_of": ["401"]}, "steps": [
    {"do": "compute", "into": "mac", "template": "{{ hex(hmac_sha256(secret, nonce)) }}"},
    {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/resource"},
     "inject": [{"target": {"kind": "header", "name": "Authorization"},
                 "template": "Mac nonce={{nonce}}, mac={{mac}}"}]},
    {"do": "receive", "capture": [
      {"source": {"from": "status"}, "into": {"kind": "temp", "name": "status", "secret": false}},
      {"source": {"from": "header", "name": "Replay-Nonce"},
       "into": {"kind": "temp", "name": "nonce", "secret": false}, "optional": true}]}]},
  {"do": "return", "response": {"body": {"json": ["/id"]}}}
]}
```

The same retry as a branch: capture the fresh nonce into another name after the first try,
then `{"do": "if", "when": {"name": "status", "one_of": ["401"]}, "then": [...]}` with the
second try inside.

What the analysis holds them to before the policy is signed (`policy/flow.rs`):

- **A test reads nothing a secret influences.** Whether a body runs, and so how many requests
  go out and when, is seen by whoever watches the requests, the log or the timing; a test on
  a secret would hand its bits out one call at a time. Influence is wider than taint: a
  secret field, a secret capture, a `run` output or a challenge code, any value computed from
  one (a MAC or a length of a secret too, though neither is tainted), and every capture into
  a public name from the answer to a request that carried such a value or went over a client
  certificate, except the status. What a test may read: a public field, a status, a public
  capture from an unauthenticated answer, and values computed from those or from a
  derivation's checked `$input`. The analysis is flow-insensitive and runs to a fixed point:
  a name captured again inside a loop from an authenticated answer is influenced everywhere,
  though its first capture was not.
- **Requests are bounded statically.** A loop's requests count as often as it may run, a
  branch as its larger side, and the operation stays within 8 requests in all; every run of a
  loop sends at least one request (a loop of computes alone, or of requests only inside a
  branch, is refused). Each request of each run is logged like a straight-line one, and the
  budgets of an operation cover all its runs. `most_requests` in the summary is the bound.
- **Bodies are straight-line steps.** A body holds only `send`, `receive`, `compute`,
  `repeat` and `if`, nested at most 2 deep; a `receive` follows its `send` in the same body.
  `await` is refused inside a body: a parked operation resumes at a step of the top level,
  and a loop around it would ask the owner several times. `run` is refused inside a body: its
  module fetch and the confinement of its output stay straight-line. Loops and branches are
  for HTTPS operations and operations with no connection (only `if` there: a loop has nothing
  to repeat); not for an operation that pays (its payment goes out once, to the merchant the
  approval names) or whose response streams.
- **Names follow every path.** Both bodies of a branch are checked like straight-line steps;
  after the branch a name is readable only when both define it, and then it carries the
  properties of both (a value tainted in one body is tainted after the branch, rule 5 and the
  other rules hold on it). Two definitions of a name must agree on what it is: computed both
  times, or captured with the same secrecy. Inside a loop, a capture may give a new value to
  a name captured before the loop with the same secrecy (the fresh nonce above); a missing
  optional capture clears the old value, so a later run never reads a stale one.
- **Confinement follows loops and branches.** The output of a `run` step, and what the
  answer to a request that carried it gives, may reach only requests fixed to the module's
  origin in either body of a branch, and across the runs of a loop (the body is followed
  until nothing new is confined).
- **The summary and its diff see inside.** Requests in a body are listed at the step of the
  loop or branch, `control` describes each loop and branch, a loop is flagged `repeat`, and a
  larger cap, a changed test, a body that gains a step or a request in a body that changes is
  `wider`. A session renewal must fill its field on every path (a loop's body counts, one
  body of a branch does not).

## Secure defaults

Where two answers were reasonable and the design left the choice open, the policy takes the
one that gives the caller less:

| Choice | Why |
| --- | --- |
| The status is the only thing an HTTPS operation returns unless `response` says more. | A server's answer may hold what the policy never meant to hand out (temporary credentials minted by the call); the owner lists what the caller needs. |
| A caller may send no query parameter that is not listed; there is no wildcard for names. | An unlisted parameter can change what the signed request does (an action, a scope, a limit). |
| A `run` output goes only into a request the policy fixes, not one of the caller's, even to the same origin. | The caller would choose the path and query around it, and so could send it to an endpoint of the site that echoes what it receives. |
| The output of a `run`, and what the response to a request that carried it gives into temporary values, are confined alike. | A site that echoes the output would otherwise hand it to a capture that may go anywhere. |
| A `run` module's limits (fuel, memory, output) are the node's, not the policy's. | One bound to audit; a policy cannot raise them. |
| The sandbox runtime is an interpreter (wasmi), not a JIT. | No code is generated at run time, and it adds about 1.3 MB to the node instead of 11.5 MB (`docs/sandbox.md`). |
| A caller may never send a query name the `send` injects. | Servers disagree on which of two equal names wins. |
| `%25` in a caller's path is refused unless `encoded_percent`. | A server or proxy that decodes twice reads another path than the one checked. Measured: no test or example of the repository needed it. |
| Dot segments are checked as sent, after `;` parameters are stripped and after one and two decodings. | Servers strip path parameters (`..;`) or decode twice. |
| Method-override parameters are refused in the query and the body unless `override_params`. | Frameworks read them as the method, so an allowed POST becomes a DELETE. |
| Placeholders are whole segments of a template the owner signs. | A placeholder the caller places can carry a secret into a parameter of its choice. |
| Old prefixes convert to templates that match the same paths (`/v1/` → `/v1/**`; `/v1` → `/v1` and `/v1/**`; `/` → `/**`). | The conversion neither widens nor silently narrows paths. |
| A stream relays nothing until `relay` lists the sends, and a send must match a pattern whole. | After the login, a caller's command runs under the owner's session. |
| An operation that reads `$input` must declare `input`; JSON and RLP schemas are closed; duplicate JSON keys are refused; the checked JSON is written back. | A key signs what the owner bounded, not what a parser disagreement lets through. |
| A body under a body contract is written again by the node and sent with the contract's content type; the amount of a payment is read from those bytes. | Two parsers that disagree on duplicates, separators or number forms cannot make the server charge another amount than the one counted. |
| An amount is a canonical decimal, at most 2^53 − 1 as a JSON number, and a decimal amount is never a JSON number. | A server that reads JSON numbers as doubles rounds bigger integers and fractions. |
| On TLS, `await` only before the connection opens; never after a step that touches it. | A parked operation holds no connection, and resuming never replays a login to a server whose challenge was for another connection. |
| One `open` per operation, first; an HTTPS `receive` directly follows its `send`. | Every response read is the one of the request before it, and every step runs on the connection the log names. |
| A loop or branch tests only a value no secret influences, a MAC or length of a secret and an authenticated answer included (its status excepted). | Which body runs is seen in the requests, the log and the timing; a test that is not tainted can still tell a bit of a secret. |
| `await` and `run` are refused inside a loop or branch; a loop is capped at 8 runs and counts against the 8 requests of an operation; an operation that pays has no loop or branch. | A parked operation resumes at a top-level step; a module fetch and its confinement stay straight-line; a payment request goes out once. |
| A field the kind marks secret or masked must be `secret: true` in the policy. | Masked values are still secrets in transit: the taint analysis and the reflection search must track them. Only `describe` shows the masked projection. |
| A public field of the kind that the policy keeps secret is not described. | The owner chose to hide it; `describe` follows the policy, not the kind. |
| Card number, expiry and code are `guessable`. | Each has few enough values (a code has 1,000 to 10,000) that a hash or MAC of it is a lookup table. |
| A one-time-code seed has at least 128 bits. | RFC 4226 asks for 128 bits and recommends 160; shorter seeds are guessable offline from a few codes. |
| The expiry is masked to its year only. | Month and year together narrow a card down; the year tells an agent whether it is current. |
| `describe` works on typed records only. | An untyped record has no schema saying which fields are public; describing it would guess. |
| Any caller the policy lists may `describe`; there is no separate permission. | What `describe` returns is public or masked by the kind and logged; a caller that may use the item already learns that much from its results. Listing it per caller would be a widening knob with no narrowing value. |
| The ssh kind allows SSH only, with the item's whole host key pinned; the vpn kind allows no connection. | A TLS stream to port 22 would send a key to a server whose host key nobody checked; a fingerprint pin cannot be compared with the key the server proves; the node speaks no VPN protocol. |
| A typed protocol login is exactly the kind's fields. | `{{password}}` as the user, or inside other text, would send the secret where the kind did not mean it. |
| MySQL refuses every plugin but `caching_sha2_password`, and full authentication without TLS. | `mysql_native_password` is SHA-1 based and replayable from a captured exchange; cleartext and the RSA exchange put the password in a form the node did not choose. |
| SFTP follows no symbolic link. | A link planted under a permitted path would reach a file outside the pattern. |
| A forward's destination is a literal of the policy. | A caller-chosen destination would make the SSH server a proxy into its network. |
| Wildcards, client certificates, relays and whole response bodies are refused unless the kind allows them; the reviewed kinds allow them only for `api`. | A kind exists to make a typical credential safe without the owner reading every line. |
| Plain HTTP and plain database, FTP or broker connections need a named sign-off in the binding, and are flagged in the summary. | A sign-off is an explicit, signed act of the owner, visible in every summary and diff. |

## Typed items

A policy may bind its record to a **kind of item**: a schema of fields, each `secret`,
`masked` or `public`, with checks on its value and a **shape** of what a policy of that kind
may do. The node re-derives the shape from the kind on every signature check and refuses a
policy that is wider, so a card policy cannot hand back the number even when a device signed
it.

```json
{"kind": "login", "pins": {"origin": "https://shop.example"}}
```

`pins` holds the value of each `pinned` field of the kind (an origin, a host, a port, a host
key): the policy fixes it, and the sealed record must hold the same value. A pinned field is
public; it may be optional (the mail kind's `pop3_host`), and a policy that does not declare
it has no pin for it, so nothing routes to it. `signoff` lists
the flags the owner signs off (`plain_http` for an `http://` origin, `plain` for an
unencrypted database, FTP or broker connection).

The reviewed kinds ship in the node (`crates/engine/src/items.json`, or `item_kinds()` in the
`client` crate):

| Kind | Fields (secret · masked · public) | Shape |
| --- | --- | --- |
| `card` | cvc · number (brand and last four), expiry (year) · holder, billing | HTTPS to the owner's destinations; JSON members back; browser fills of its roles at the merchant's page ([Typed browser fills](#typed-browser-fills)); every use waits for the owner's approval |
| `login` | password, totp, session · username (email) · origin (pinned), session_expires | HTTPS to the pinned origin only; may capture `session`; browser fills of its roles at the pinned origin only |
| `oauth` | client_secret, refresh_token, access_token · — · provider (pinned), client_id, scopes | HTTPS; JSON members back; captures the tokens |
| `identity` | national_id · name, birth_date, phone, email, address · — | HTTPS; JSON members back |
| `totp` | seed (≥128 bits) · account · digits, period, issuer | derivations only |
| `ssh` | password, private_key · — · host, port, host_key (pinned), user | SSH to the pinned host and port, pinning exactly the item's host key (a whole key); signs in with exactly `{{user}}` and `{{password}}` or `{{private_key}}`; relay allowed (commands, shell, SFTP, forwards) |
| `database` | password · — · engine, host, port, tls (pinned), database, user, ca | TLS to the pinned host and port; relay allowed |
| `ftp` | password · — · host, port, mode (pinned), user | FTP over TLS to the pinned host and port, `tls` as the pinned mode (`implicit`, `explicit` = `starttls`; any other mode, `plain` included, allows no operation); signs in with exactly `{{user}}` and `{{password}}`; relay allowed |
| `mail` | password, token · user (email) · smtp_host, smtp_port, imap_host, imap_port, pop3_host, pop3_port (optional) (pinned) | SMTP to the pinned SMTP server, IMAP to the pinned IMAP server, POP3 to the pinned POP3 server (none when not declared); signs in with exactly `{{user}}` and `{{password}}` or `{{token}}`; relay allowed |
| `queue` | password, sasl_secret, nkey_seed, client_key · — · protocol, host, port, tls (pinned), user, client_id | TLS to the pinned host and port; relay allowed |
| `vpn` | private_key, psk · — · protocol, host, port (pinned), peer_public_key, identity | none yet |
| `api` | free fields, as an untyped record | anything an untyped policy may do; nothing is described |

The checks a field may carry:

| Check | Holds when |
| --- | --- |
| `luhn` | 12 to 19 digits whose Luhn checksum holds. |
| `expiry` | `MM/YY` or `MM/YYYY`, and the node's clock is before the first day of the next month (UTC). Checked when the device seals (by its clock) and by the node on every use (by its own). |
| `cvc` (`number`) | 3 digits, or 4 for a brand that uses 4 (IIN 34 and 37); 3 or 4 when the brand is unknown. |
| `origin` | exactly `https://host[:port]`: lower case, no path, query, fragment, user info, wildcard or leading-zero port; `http://` only with the `plain_http` sign-off. |
| `host` | a lower-case DNS name. |
| `integer` (`min`, `max`) | a decimal without leading zeros within the bounds. |
| `length` (`min`, `max`) | the byte length within the bounds. |
| `pattern` (`regex`) | the whole value matches (the `regex` crate, at most 256 bytes). |
| `one_of` (`values`) | one of the values, exactly. |
| `email` | `local@domain`: a local part of at most 64 printable characters, and a lower-case host name of at least two labels. |
| `date` | `YYYY-MM-DD`, a real day (leap years included). |
| `base32` (`min_bits`) | RFC 4648 base32 (spaces and padding ignored) of at least that many bits. |
| `base64_key` (`bytes`) | standard base64 of exactly that many bytes. |
| `ssh_host_key` | `algorithm base64` whose blob names the same algorithm (`rsa-sha2-*` keys carry `ssh-rsa`; an Ed25519 key is 32 bytes), or `SHA256:` and a 32-byte fingerprint. |
| `signoff` (`values`, `flag`) | the value is not one of `values`, or the binding signs off `flag`. |

Card brands follow the IIN ranges of ISO/IEC 7812 (Visa, Mastercard, American Express,
Discover, JCB, Diners Club, UnionPay, Mir); no kind or check names a company or site
beyond that standard.

A policy of a kind must, beyond every rule of an untyped policy:

- declare only fields of the kind, keep every required field, keep secret and masked fields
  secret and guessable fields guessable;
- pin every pinned field it declares, with a value that passes the field's checks, and sign
  off only flags the kind's checks name;
- use only the connections of the shape; send only to the pinned origin (`login`) or the
  pinned host and port (`ssh`, `database`, `ftp`, `queue`), or the pinned server of its
  connection (`mail`: SMTP, IMAP and POP3 each to their own), with no wildcard unless the
  shape allows one; use no client certificate, relay or capture the shape does not allow;
- return no more than the shape: `status` < `json` (JSON members) < `all` (the whole body);
- on a protocol connection (`ssh`, `smtp`, `imap`, `pop3`, `ftp`), sign in with each `login`
  member exactly
  `{{field}}` of the field the shape's `login` names for it (`user`, `password`, `key`,
  `token`), and nothing else (no answers, no literals around the secret); for SSH, pin exactly
  the item's `host_key`, which must be a whole key: a `SHA256:` fingerprint passes the field's
  check but not this rule, since the node compares keys, not fingerprints. A shape with a
  protocol connection must name its `login` (and `host_key` for SSH) and route to pinned
  hosts only. A shape's `tls` names a pinned field whose value fixes the `tls` of every
  `open`: `implicit` or `explicit` (`starttls`); any other value allows none.
 The database, queue and VPN kinds allow no protocol connection yet.

### Custom kinds

The owner's device can sign a kind of its own (`DeviceKey::sign_kind`, `sign_kind` in the
`client` crate); a policy binds it with `"custom": <signed kind>`. The node checks the
signature against the owner's known devices like a policy's, and holds the kind to the same
rules as a reviewed one, so no node release is needed. A custom kind cannot take the name of
a reviewed kind.

```json
{"name": "door", "description": "A door code.",
 "fields": [{"name": "site", "disclosure": "public", "pinned": true, "checks": [{"check": "origin"}]},
            {"name": "code", "disclosure": "secret", "guessable": true,
             "checks": [{"check": "pattern", "regex": "[0-9]{6}"}]}],
 "shape": {"connections": ["https"], "destinations": {"from": "origin", "field": "site"},
           "returns": "status"}}
```

### `describe`

A call of operation `:describe` with body `{"kind": "describe"}` on a typed record returns
the public fields and the masked projection of masked fields, computed by the node, never a
secret field:

```text
{"kind": "card", "fields": [{"name": "number", "disclosure": "masked", "value": "visa ••••4242"},
                            {"name": "expiry", "disclosure": "masked", "value": "2027"},
                            {"name": "holder", "disclosure": "public", "value": "Jane Doe"}]}
```

Any caller the policy lists may ask (`sign_describe_call` in the `client` crate). The node
checks the call's signature like any other, writes a `describe` entry to the log, then
answers. A record without a kind is refused (`the record is not a typed item`).

Masks: `card` (brand and last four, from 12 digits), `email` (first character and domain),
`initial` (first character), `year` (of an expiry or a date), `last2` (from 8 characters),
`last4` (from 12 characters). Shorter values show bullets only.

## Summaries and risk flags

`summarize(policy, previous)` (`engine::policy::summarize`, and `summarize` in the `client`
crate, which checks the policy first) gives the owner, in JSON:

- per secret field: each place it goes (scheme, host, port), in what form (a header, a query
  parameter, a path parameter, the body, a client identity, a stream send, the sign-in of a
  protocol connection and its mechanism, a command on one, a browser field with its selector
  and frame (going to the page's origin and to the CDP endpoint), or the output of a
  derivation and whether that is one-way);
- per operation: the connection and destinations, each request (fixed, or the caller's
  methods, path templates, headers and query allow-list), the injections, the response
  projection or relay patterns, the input schema, and each `run` step (`runs`: the module's
  URL or library, its origin, its pin or `unpinned`, the entry, the inputs and the output
  name; for a script its URL, its pin and `engine: "js"`; the `limits` the policy sets); a secret read by a module's input is listed as going in `module_input` to the
  module's origin; `most_requests`, the most requests one use makes, and `control`, its
  loops and branches in words (a request inside one is listed at the step of the loop or
  branch);
- the callers with their operations and limits, and the item with its pins and sign-offs;
- `lines`, the text of `Policy::summary()`;
- the risk flags, each with a code, a place and words:

| Code | When |
| --- | --- |
| `outside_origin` | A destination is not the item's origin or under it. |
| `wildcard` | A destination is a `*.` pattern. |
| `plain_http` | The item's origin is `http://`. |
| `plain_signoff` | The owner signs off another plain-text connection. |
| `raw_input` | An operation takes any bytes (`{"raw": {}}`). |
| `derive_reversible` | An output is not one-way: it holds an encryption, a key agreement or an XOR of a secret. |
| `relay` | A stream relays the caller's sends, or a WebSocket the caller's frames. |
| `relay_broad` | A relay pattern matches broadly (`.*`, `.+`, a negated class). |
| `response_all` | The whole response body goes back (`"all"` or `"stream"`). |
| `query_any` | A caller's query parameter takes any value. |
| `encoded_percent` | The caller's path may hold `%25`. |
| `override_params` | The caller may send method-override parameters. |
| `client_certificate` | A client certificate goes to a destination. |
| `run_unpinned` | A `run` step fetches its module without a `sha256` pin: the site can change the code that reads the secrets. |
| `frames_unpinned` | A WebSocket relays the caller's frames of a kind with no shape (or a `raw` shape with no pattern). |
| `server_frames` | A WebSocket hands the server's messages back to the caller, or an SSH shell what it prints. |
| `password_to_server` | A protocol connection signs in with a mechanism that hands the server the password itself: SSH `password`, `plain`, `login`, Redis `auth`, FTP and POP3 `user` (not `scram-sha-256`, `publickey`, `xoauth2` or `apop`). |
| `weak_mechanism` | A protocol connection signs in with POP3 `apop` (MD5 over the server's timestamp and the password), or a template computes `md4` (NTLM): whoever reads the exchange can test guesses of the password offline. |
| `param_unpinned` | A command parameter of the caller has no pattern (only its length bounds it). |
| `mail_relay` | The caller sends mail over SMTP as the item's account. |
| `shell_relay` | The caller types into an SSH shell. |
| `remote_forward` | An SSH remote forward: the server listens on the policy's address and port, and the one connection it forwards there reaches the caller. |
| `wildcard_bind` | A remote forward binds every address of the server (`*`, `0.0.0.0`, `::`): anyone who reaches the server can open the forwarded connection. |
| `plain_datagram` | An operation sends UDP datagrams, without TLS: what they carry is readable on the path. |
| `browser_fill` | The node types secrets into a page in a browser over CDP: the page and the browser behind the endpoint get them, and the node cannot check the page's TLS through CDP. |
| `frame_origin` | A fill puts values into a frame of another origin than the page's. |
| `browser_shared` | A browser connection without the endpoint's `exclusive` grant: the agent's controller, or any other client of the endpoint, may be attached to the page while the node fills it. |
| `vend` | An operation hands back a credential minted from the secret ([Vending](#vending)): the caller holds it until it expires. |
| `repeat` | A loop sends requests again, up to the operation's `most_requests`: a request that is not idempotent can take effect more than once. |
| `caller_amount` | The caller chooses the amount of a payment (a query parameter, an input member, a body member or a form field), within the contract's bounds; the spending limits and approvals apply. |
| `wider` | Against `previous`: a new destination, method, path, header, query rule, injection, operation, caller or caller key; a body contract changed or removed (one added narrows); more of the response; a looser limit; a new sign-in, host key, TLS mode, command or mail rule; a browser fill changed; a field made public or not guessable; a payment changed or an approval dropped; a session rule changed; a vended lifetime made longer or its expiry read elsewhere; open limits or a protocol changed; the item unbound or its pins and sign-offs changed; a loop that may run more times, the test of a loop or branch changed, a body that gains a step, or more requests in one use. |
| `new_destination` | Against `previous`: a destination it did not have. |

What changed without widening (an operation or a caller removed) is listed in `changes`.
The diff is conservative: a change it cannot rank counts as wider.

## JSON Schema

`crates/engine/policy.schema.json` (`engine::policy::JSON_SCHEMA`, `policy_json_schema()` in
the `client` crate) is a JSON Schema (draft 2020-12) of the policy, the item binding and
kinds. It is written by hand and tested: every policy of the README and its translations,
every block of this reference, the converted fixtures, typed policies and the reviewed kinds
hold against it, and a member the parser refuses anywhere in them, the schema refuses too. A
draft that holds is well formed; signing also runs the checks a schema cannot express (the
analysis, path templates, the shape of the kind).

## Approvals

An operation that needs the owner's approval ([Operations that wait](#operations-that-wait))
is described by the node in an `ApprovalSummary`: a random id, the node, owner, record
and generation, caller and operation, destination and origin, an amount (a decimal and an
ISO 4217 code), the item's `describe` view and at most 32 lines, created and expiring at
most five minutes apart. The caller writes no part of it. The owner's device signs an
`Approval`: the id, the SHA-256 of the summary's canonical bytes (domain
`approval-summary/v1`), the device and the time, signed under the domain `approval/v1` with
the node, owner and record. The node accepts it when the id and hash are those of the summary
it built, the device is a known device of the owner, and it was issued while the summary was
open. `approve` in the `client` crate refuses a summary of another node or one that lapsed.

## Operations that wait

An operation waits for the owner at an `await`, or before it sends anything when it needs
the owner's approval. The node then keeps it **in memory only**: the opened fields, the
temporary values, the last response, under a random 16-byte id, for at most five minutes.
Nothing of it is written anywhere or handed back. It is dropped when it lapses, when the
owner revokes the node's grant and when the node restarts. A node keeps at most 8 waiting
operations per owner, 256 in all and 128 MiB of their values; an operation that may wait is
refused (`parked_full`, HTTP 429) before it sends anything when there is no room.

The caller gets, as the `ok` of `POST /call` (`Output::Pending`):

```text
{"kind": "challenge", "id": "<base64url>", "challenge": "sms", "hint": "...", "expires_ms": ...}
{"kind": "approval_required", "id": "<base64url>", "summary": {...}}
```

and resumes with a call of the **same caller, record and operation** whose body is
`{"kind": "resume", "id": "<base64url>"}` (`Body::resume`, `sign_resume_call` in the `client`
crate), signed like any call. While the operation still waits, the node answers with the same
pending reply. An id is taken only from the caller that started the operation, on the record
it was left with (the one the node sealed before it waited, if it sealed one): for anyone
else, and once the operation went on, lapsed or was dropped, the node answers
`parked_unknown`, the same as for an id nobody parked.

The owner's device acts on it, never the caller:

- **A code**: `DeviceKey::answer_challenge` (`answer_challenge` in the `client` crate) signs
  the node, owner, id, the SHA-256 of the code, the device and the time (domain `answer/v1`)
  and seals all of it with the code to the node (HPKE, as a grant). `POST /answer` takes it
  when a known device of the owner signed it, after the challenge opened, for a challenge
  that waits for a code, and the code matches the pattern; once. The log records an `answer`
  entry (operation and device), never the code.
- **An approval**: an `Approval` of the summary the node built (`POST /approve`, see
  [Approvals](#approvals)). The log records an `approve` entry with the summary's SHA-256.

### Approvals at run time

An operation waits for approval before it sends anything when:

- the operation says `"approval": true`;
- the item's kind says so: every use of a `card` waits (`"approval": true` in its shape),
  whatever the policy or the spending limits say;
- it declares a `payment` that no spending limit of the record covers, or that is above one.

The caller's payload waits with the operation, exactly as it was signed and checked: the
request (as the body contract wrote it again), the input, the TLS or UDP exchanges, the
commands and SMTP messages of a protocol connection (SSH and SFTP, PostgreSQL, MySQL, Redis,
SMTP, IMAP, POP3, FTP, MQTT, AMQP 0-9-1 and 1.0). Nothing is sent, and no connection is
opened, before the approval; once approved, the resume (which carries no payload) runs what
was signed. It counts against the 128 MiB of waiting values and is wiped when the operation
goes on, lapses or is dropped. A resumed protocol or browser operation takes a connection
slot like any call that opens one.

An operation that runs on a **streaming call** (a WebSocket, an SSH shell or forward, a live
MQTT relay, an HTTPS response whose body streams) cannot wait: the stream is the caller's
call, and the resume is another call. Such an operation with `"approval": true`, a
`payment`, or an item whose kind waits for approval is refused when the policy is signed
(`policy_invalid`: "an operation that streams does not wait for the owner's approval"). A
protocol operation that runs commands and ends (no `frames`, no `server` relay) waits like
any other.

The node builds the summary: the destination of the first request, the origin (the
merchant: `https://host[:port]` of that destination, else the item's origin), the amount and
currency of the payment, the item's `describe` view, and lines the node writes itself (why it
waits). Nothing in it comes from the caller as text. An approval is for that summary only:
another amount, another id, or the same approval again is refused.

### Payments and spending limits

```json
{"name": "charge",
 "payment": {"amount": {"from": "query", "name": "amount"}, "currency": "EUR", "exponent": 2},
 "steps": [
   {"do": "open", "connection": "https", "destinations": [{"host": "pay.example", "port": 443}]},
   {"do": "send", "request": {"from": "caller", "methods": ["POST"], "paths": ["/v1/charges"],
                              "query": [{"name": "amount", "required": true, "min": "1", "max": "500000"}]},
    "inject": [{"target": {"kind": "header", "name": "Authorization"}, "template": "Bearer {{key}}"}]},
   {"do": "return"}
 ]}
```

`payment` says how much the operation pays, as an integer of minor units (`exponent` digits
after the point: 2 for EUR, 0 for JPY, at most 8) of `currency` (an ISO 4217 code the policy
fixes). The amount comes only from a value the contract checked:

| `amount` | Where |
| --- | --- |
| `{"from": "query", "name": "amount"}` | A query parameter of the caller's request whose rule is `required` with `min` (at least 0) and `max` (at most 10^18). |
| `{"from": "input", "pointer": "/amount"}` | A member of the checked JSON input that is a required `number` with `min` and `max`, not `set`. |
| `{"from": "body", "pointer": "/amount"}` | A member of the caller's JSON body under its [body contract](#the-body-contract): required, not `set`; a `number` (`max` at most 2^53 − 1) or `string` with `min` (at least 0) and `max` (at most 10^18). |
| `{"from": "form", "name": "amount"}` | A field of the caller's form body under its body contract: `required`, with `min` (at least 0) and `max` (at most 10^18). |
| `{"from": "fixed", "value": "500"}` | A decimal integer the policy states. |

At run time a value that is not a decimal integer (`12.5`, `1e3`), or a parameter given twice,
is refused before anything happens. A query that carries the amount holds no `;` (some
servers split a query there too, so `amount=1&note=x;amount=9` would carry a second amount);
write `%3B`.

**Amounts in a body.** The node reads the amount from the body it wrote again and sends, by
the parser that wrote it, so the amount the limits count and the approval shows is the one
the site receives. `"format": "decimal"` (body and form) reads major units with exactly
`exponent` digits after a point (`"12.50"` for EUR, `"500"` for JPY) from a JSON `string` or
a form field with no other value rule; a JSON number is never read as a decimal (many servers
read it as binary floating point). An amount is written `0` or `[1-9][0-9]*` (with the point
and digits for a decimal) and nothing else: no sign, exponent, leading zero, space or other
digits; at most 10^18 minor units, and 2^53 − 1 for a JSON number, the largest integer a
server that reads JSON numbers as doubles reads exactly. The currency is the policy's: a body
member or form field that holds it is named with `"currency_at"` (a pointer for `body`, a
field for `form`), and that member, and every member, field or query parameter whose name
holds `currency` (any case), must be required and `equals` the payment's currency, or the
policy is refused. An operation that pays from the caller's request has exactly one `send`
that takes it (a second would send the same payment twice for one count), and a paying JSON
body declares every member with a scalar type, a value rule or `set`: a member with neither
leaves the caller room for a second amount the node does not read.

The owner's device signs **spending limits** for one record on one node
(`DeviceKey::sign_limits`, `sign_limits` in the `client` crate; `POST /limits`):

```text
{"node": "...", "owner": "alice", "record_id": "card",
 "rules": [{"currency": "EUR", "per_payment": "50", "per_day": "100", "per_month": "500"},
           {"currency": "EUR", "merchant": "https://shop.example", "per_day": "20"}],
 "device": "...", "issued_ms": ..., "signature": "..."}
```

Each rule bounds one currency, at one merchant (an exact origin) or at any, with at most a
decimal `per_payment`, `per_day` (the last 24 hours) and `per_month` (the last 30 days). A
node takes them from a known device of the owner, issued within five minutes of its clock and
after the limits it holds; they replace those. Before an operation with a `payment` sends
anything, the node checks the amount against every rule that applies, with the payments it
counted. Within all of them (and at least one applies), the payment is counted at once,
under the same lock as the check, so payments made together cannot each fit a limit they
exceed together; otherwise the operation waits for approval, and the payment is counted when
it goes on. Limits and payments are written to the log sealed under a key only the node
derives from its own key (`limits` and `spend` entries), so a restarted node counts them again
and the log store reads neither amounts nor merchants. A node remembers at most 4096 payments
of a record within 30 days; beyond, every payment waits.

### Sessions

```json
{"name": "session", "secret": true, "optional": true,
 "session": {"lifetime_ms": 3600000, "expires": "session_expires",
             "renew": {"by": "operation", "name": "login"}}}
```

A secret field that holds a session the node obtains. When a `receive` captures into it, the
node writes `now + lifetime_ms` (at most 30 days) into the field `expires` (public, optional,
with no session of its own) and seals both into the new record, as any capture. Before an
operation reads the session, the node checks its expiry; when it lapsed (or there is none):

- `{"by": "operation", "name": "login"}`: the node runs that operation of the policy first
  (HTTPS, a fixed request only, no `await`, `payment` or approval; it captures into the
  session and does not read it; a login with the stored password), then the operation asked
  for, with the new session;
- `{"by": "owner"}`: the node refuses with `session_expired`; the owner logs in on the
  device and seals the new session with `Record::update` (`update_record` in the `client`
  crate), which writes its expiry too, one generation later.

### Vending

```json
{"name": "mint",
 "vend": {"lifetime_ms": 3600000,
          "expires": {"source": {"from": "json", "pointer": "/expires_in"}, "format": "seconds"}},
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "sts.example.com", "port": 443}]},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/token"},
   "inject": [{"target": {"kind": "header", "name": "Authorization"}, "template": "Bearer {{access_token}}"},
              {"target": {"kind": "body"}, "template": "scope=read&duration=900"}]},
  {"do": "return", "response": {"body": {"json": ["/token", "/expires_in"]}}}]}
```

An operation whose output is a credential the secret mints: a short-lived token of a token
service, a signed URL, a token the node signs itself. The caller keeps what it gets, so the
node bounds it: the credential must expire within `lifetime_ms` (1 second to 12 hours).

- **HTTPS**: the requests are fixed by the policy (no caller contract: the caller chooses no
  scope and no lifetime); the expiry is read from the response by a capture source (`json`,
  `header`, `regex`, …, not `all`), and the operation returns declared JSON members only.
  After the response, before anything goes back, the node reads the expiry in `format`
  (`unix` seconds, `unix_ms`, `rfc3339`, or `seconds` from now) and checks it is at most
  `now + lifetime_ms + 60 s` (clock allowance). An expiry that is missing, unreadable or too
  late refuses the call with `vend_refused`, and the response never leaves the node.
- **No connection**: the expiry is a member of the operation's JSON input that the node
  `set`s (`unix` or `unix_ms`, the format's unit) with an `offset` at most `lifetime_ms`,
  checked when the policy is signed; the output template reads `$input`, the checked input
  that holds it. Whatever the caller sends in that member is overwritten.

A vend is logged (`vend`, with the expiry) under the owner. A summary flags `vend`, and a
new version that makes the lifetime longer or reads the expiry elsewhere counts as wider.

### Delegation and emergency access

An owner can let another owner's callers use one record, without handing over the record key
or the values (`docs/design.md`, section 8b). A device of the owner signs a `Delegation`
(`client::delegate`, `POST /delegate` with the record):

- **the delegated policy**: the record's policy or narrower, signed by the same device. It
  declares the same fields and item binding; every operation it has is one the record's
  policy has, no wider (the [summary diff](#summaries-and-risk-flags) against the record's
  policy finds nothing wider); it captures into no field (a delegate never seals a new
  generation of the owner's record); its callers are the delegate's. A delegate's call
  names the delegation's id (signed with the call) and runs under this policy only; its
  log entries carry the caller as `delegate/caller`, under the owner, and the call costs the
  owner's rate limits like any. An approval it waits for (an operation marked `approval`, a
  card, a payment over the limits) goes to the owner's device with the summary's `caller`
  the delegate's caller and `delegate` the delegate, so the owner sees who acted for whom;
  the delegate resumes it with the summary's id, as the owner's callers do;
- **the record's policy, by hash**: if the owner changes the record's policy, the
  delegation no longer holds (`delegation_unknown`), and the owner delegates again;
- **the record and log keys, sealed to the node** (HPKE), so the node runs a delegated call
  even while the owner holds no grant — which emergency access needs;
- **a lifetime** of at most 366 days, and a **waiting period**: 0, or 1 hour to 90 days for
  emergency access. The delegate's first call starts the wait (an `access_request` entry
  under both owners) and is refused with `delegation_waiting` and the time it opens; a
  device of the owner can cancel the request meanwhile (`client::change_delegation`,
  `cancel`, `POST /delegation/change`), and the next call waits the whole period again.

A device ends a delegation with `revoke`; a revocation of the owner's grant ends all of its
delegations; a delegation whose device the node no longer knows stops working. At most 16
delegations per record and 64 per owner. Delegations survive a restart (the log keeps them
sealed under the node's state key) but not a hand-over to a successor: the record key is
sealed to this node, so the owner delegates again on the new one.

### Next

Reading a code from a `mail` item of the owner is not done yet. Amounts in multipart or XML
bodies are not read (a body contract is JSON or a form), and an `await` on a TLS connection
that is already open stays refused (see [`await`](#await)).

## Worked examples: signing and encryption schemes

The schemes below are policies over the existing functions and steps, with no code for any
scheme. Each operation here is the one `crates/engine/tests/schemes.rs` reads from this file,
signs, runs in-process against a fake server and checks against the scheme's published
examples or a verifier written in the test (results and test names: `docs/design.md`,
section 11). Field names: `key` is a private key (a raw P-256 scalar for ES256, a PEM block for
RSA), `secret` a shared key, `access_token`, `refresh_token`, `card_number` and
`web_session` secrets, `client_id`, `user`, `server_key` (an RSA public key, PEM) and `recipient`
(a P-256 public key, SEC1) public.

A public key a header must carry (a JWK) comes from the private key: `hpke_public("p256",
key)` is the SEC1 point of a raw P-256 scalar, so `x` and `y` are its bytes 1 to 32 and 33 to
64. A JSON header is written as text around `{{ }}` in a `compute`, which needs one level of
escaping in JSON instead of three.

### DPoP (RFC 9449)

A refresh at the token endpoint with a DPoP proof, retried with the server's nonce. The proof
is an ES256 JWT over `jti` (`$nonce`, new for every request), `htm`, `htu`, `iat` and, on the
retry, `nonce`; the new tokens are sealed into the record.

```json
{"name": "dpop-token",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "auth.example.com", "port": 443}]},
  {"do": "compute", "into": "dpop_header", "template": "{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{{ b64urlraw(slice(hpke_public(\"p256\", key), \"1\", \"32\")) }}\",\"y\":\"{{ b64urlraw(slice(hpke_public(\"p256\", key), \"33\", \"32\")) }}\"}}"},
  {"do": "compute", "into": "dpop_head", "template": "{{ b64urlraw(dpop_header) }}"},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/token"},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/x-www-form-urlencoded"},
    {"target": {"kind": "header", "name": "DPoP"}, "template": "{{ dpop_head + \".\" + b64urlraw(json_set_number(json_set(json_set(json_set(\"{}\", \"jti\", $nonce), \"htm\", $method), \"htu\", \"https://\" + $host + $pathname), \"iat\", $unix)) + \".\" + b64urlraw(p256_sign(key, dpop_head + \".\" + b64urlraw(json_set_number(json_set(json_set(json_set(\"{}\", \"jti\", $nonce), \"htm\", $method), \"htu\", \"https://\" + $host + $pathname), \"iat\", $unix)))) }}"},
    {"target": {"kind": "body"}, "template": "grant_type=refresh_token&client_id={{ pct(client_id) }}&refresh_token={{ pct(refresh_token) }}"}]},
  {"do": "receive", "capture": [{"source": {"from": "header", "name": "DPoP-Nonce"}, "into": {"kind": "temp", "name": "dpop_nonce", "secret": false}}]},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/token"},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/x-www-form-urlencoded"},
    {"target": {"kind": "header", "name": "DPoP"}, "template": "{{ dpop_head + \".\" + b64urlraw(json_set(json_set_number(json_set(json_set(json_set(\"{}\", \"jti\", $nonce), \"htm\", $method), \"htu\", \"https://\" + $host + $pathname), \"iat\", $unix), \"nonce\", dpop_nonce)) + \".\" + b64urlraw(p256_sign(key, dpop_head + \".\" + b64urlraw(json_set(json_set_number(json_set(json_set(json_set(\"{}\", \"jti\", $nonce), \"htm\", $method), \"htu\", \"https://\" + $host + $pathname), \"iat\", $unix), \"nonce\", dpop_nonce)))) }}"},
    {"target": {"kind": "body"}, "template": "grant_type=refresh_token&client_id={{ pct(client_id) }}&refresh_token={{ pct(refresh_token) }}"}]},
  {"do": "receive", "capture": [
    {"source": {"from": "json", "pointer": "/access_token"}, "into": {"kind": "field", "name": "access_token"}},
    {"source": {"from": "json", "pointer": "/refresh_token"}, "into": {"kind": "field", "name": "refresh_token"}}]},
  {"do": "return", "response": {"body": {"json": ["/token_type", "/expires_in"]}}}
 ]}
```

A resource request with the bound token adds `ath`, the SHA-256 of the token. `ath` is a
hash of a secret alone, so it stays *tainted* (rule 3): it is the **last** member, because
`json_set` refuses a tainted object meeting a controlled value (rule 2), and the server's
`nonce` is controlled. The caller's request (GET only, so the retry repeats nothing that
changes state) goes once without a nonce and once with the one the server answered:

```json
{"name": "dpop-call",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "compute", "into": "dpop_header", "template": "{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{{ b64urlraw(slice(hpke_public(\"p256\", key), \"1\", \"32\")) }}\",\"y\":\"{{ b64urlraw(slice(hpke_public(\"p256\", key), \"33\", \"32\")) }}\"}}"},
  {"do": "compute", "into": "dpop_head", "template": "{{ b64urlraw(dpop_header) }}"},
  {"do": "send", "request": {"from": "caller", "methods": ["GET"], "paths": ["/v1/**"]},
   "inject": [
    {"target": {"kind": "header", "name": "Authorization"}, "template": "DPoP {{ access_token }}"},
    {"target": {"kind": "header", "name": "DPoP"}, "template": "{{ dpop_head + \".\" + b64urlraw(json_set(json_set_number(json_set(json_set(json_set(\"{}\", \"jti\", $nonce), \"htm\", $method), \"htu\", \"https://\" + $host + $pathname), \"iat\", $unix), \"ath\", b64urlraw(sha256(access_token)))) + \".\" + b64urlraw(p256_sign(key, dpop_head + \".\" + b64urlraw(json_set(json_set_number(json_set(json_set(json_set(\"{}\", \"jti\", $nonce), \"htm\", $method), \"htu\", \"https://\" + $host + $pathname), \"iat\", $unix), \"ath\", b64urlraw(sha256(access_token)))))) }}"}]},
  {"do": "receive", "capture": [{"source": {"from": "header", "name": "DPoP-Nonce"}, "into": {"kind": "temp", "name": "dpop_nonce", "secret": false}}]},
  {"do": "send", "request": {"from": "caller", "methods": ["GET"], "paths": ["/v1/**"]},
   "inject": [
    {"target": {"kind": "header", "name": "Authorization"}, "template": "DPoP {{ access_token }}"},
    {"target": {"kind": "header", "name": "DPoP"}, "template": "{{ dpop_head + \".\" + b64urlraw(json_set(json_set(json_set_number(json_set(json_set(json_set(\"{}\", \"jti\", $nonce), \"htm\", $method), \"htu\", \"https://\" + $host + $pathname), \"iat\", $unix), \"nonce\", dpop_nonce), \"ath\", b64urlraw(sha256(access_token)))) + \".\" + b64urlraw(p256_sign(key, dpop_head + \".\" + b64urlraw(json_set(json_set(json_set_number(json_set(json_set(json_set(\"{}\", \"jti\", $nonce), \"htm\", $method), \"htu\", \"https://\" + $host + $pathname), \"iat\", $unix), \"nonce\", dpop_nonce), \"ath\", b64urlraw(sha256(access_token)))))) }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

Without `if` the retry is unconditional: it is right for a server that always asks for a
nonce first. A server that accepts the first proof sends no `DPoP-Nonce`, the capture
fails, and the call fails; a retry only on `use_dpop_nonce` waits for `if`
([Loops and branches](#loops-and-branches)).

### HTTP Message Signatures (RFC 9421)

The caller's request signed over `@method`, `@authority`, `@path`, `@query` and
`Content-Digest` (RFC 9530) of its body. The signature base, unescaped:

```text
"@method": {{$method}}
"@authority": {{$host}}
"@path": {{$pathname}}
"@query": ?{{$query}}
"content-digest": sha-256=:{{ b64(sha256($body)) }}:
"@signature-params": {{sig_params}}
```

```json
{"name": "signed-call",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "compute", "into": "sig_params", "template": "(\"@method\" \"@authority\" \"@path\" \"@query\" \"content-digest\");created={{ $unix }};keyid=\"client-1\";alg=\"ed25519\""},
  {"do": "send", "request": {"from": "caller", "methods": ["GET", "POST"], "paths": ["/v1/**"],
                             "query": [{"name": "page", "pattern": "[0-9]{1,4}"}]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Digest"}, "template": "sha-256=:{{ b64(sha256($body)) }}:"},
    {"target": {"kind": "header", "name": "Signature-Input"}, "template": "sig1={{ sig_params }}"},
    {"target": {"kind": "header", "name": "Signature"}, "template": "sig1=:{{ b64(ed25519_sign(key, \"\\\"@method\\\": \" + $method + \"\\n\\\"@authority\\\": \" + $host + \"\\n\\\"@path\\\": \" + $pathname + \"\\n\\\"@query\\\": ?\" + $query + \"\\n\\\"content-digest\\\": sha-256=:\" + b64(sha256($body)) + \":\\n\\\"@signature-params\\\": \" + sig_params)) }}:"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

The other algorithms change the function and `alg`: `ecdsa-p256-sha256` is
`p256_sign(key, ...)` (`r || s`, as RFC 9421 section 3.3.4 asks), `rsa-pss-sha512` is
`rsa_sign_pss("sha512", pem(key), ...)` (salt of 64 bytes), `hmac-sha256` is
`hmac_sha256(secret, ...)`. `@authority` is `$host` because the destination's port is 443;
`$authority` adds any other port. A header field the policy injects can be covered
(`content-digest` here, or a `Date` from `time($unix, ...)`), and so can a header the
**caller** sets, with `$header("name")` for a header the contract lists
([Request components, AEAD parts and public keys](#request-components-aead-parts-and-public-keys)).

### Hawk

The `Authorization: Hawk` header over the request and a payload hash. The policy fixes the
content type, which the payload hash covers, and the port (`443`); `hawk-call-headers` below
reads both from the request instead (`$header("content-type")`, `$port`):

```json
{"name": "hawk-call",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "send", "request": {"from": "caller", "methods": ["GET", "POST"], "paths": ["/v1/**"]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/json"},
    {"target": {"kind": "header", "name": "Authorization"}, "template": "Hawk id=\"{{ user }}\", ts=\"{{ $unix }}\", nonce=\"{{ $nonce }}\", hash=\"{{ b64(sha256(\"hawk.1.payload\\napplication/json\\n\" + $body + \"\\n\")) }}\", mac=\"{{ b64(hmac_sha256(secret, \"hawk.1.header\\n\" + $unix + \"\\n\" + $nonce + \"\\n\" + $method + \"\\n\" + $path + \"\\n\" + $host + \"\\n443\\n\" + b64(sha256(\"hawk.1.payload\\napplication/json\\n\" + $body + \"\\n\")) + \"\\n\\n\")) }}\""}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

### ACME (RFC 8555) and JWS

A new account: a nonce from `newNonce`, then the caller's payload in a flattened JWS with the
account key as `jwk`:

```json
{"name": "acme-new-account",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "acme.example.com", "port": 443}]},
  {"do": "compute", "into": "acme_jwk", "template": "{\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{{ b64urlraw(slice(hpke_public(\"p256\", key), \"1\", \"32\")) }}\",\"y\":\"{{ b64urlraw(slice(hpke_public(\"p256\", key), \"33\", \"32\")) }}\"}}"},
  {"do": "send", "request": {"from": "fixed", "method": "HEAD", "path": "/acme/new-nonce"}},
  {"do": "receive", "capture": [{"source": {"from": "header", "name": "Replay-Nonce"}, "into": {"kind": "temp", "name": "nonce1", "secret": false}}]},
  {"do": "send", "request": {"from": "caller", "methods": ["POST"], "paths": ["/acme/new-account"]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/jose+json"},
    {"target": {"kind": "body"}, "template": "{\"protected\":\"{{ b64urlraw(json_set(json_set(acme_jwk, \"nonce\", nonce1), \"url\", \"https://\" + $host + $pathname)) }}\",\"payload\":\"{{ b64urlraw($body) }}\",\"signature\":\"{{ b64urlraw(p256_sign(key, b64urlraw(json_set(json_set(acme_jwk, \"nonce\", nonce1), \"url\", \"https://\" + $host + $pathname)) + \".\" + b64urlraw($body))) }}\"}"}]},
  {"do": "return", "response": {"headers": ["Location", "Replay-Nonce"], "body": "all"}}
 ]}
```

Every later request is signed with `kid`, the account URL. The operation finds it by key
(`onlyReturnExisting`, RFC 8555 section 7.3.1), so nothing is stored between calls; each
request takes the nonce of the response before it:

```json
{"name": "acme-call",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "acme.example.com", "port": 443}]},
  {"do": "compute", "into": "acme_jwk", "template": "{\"alg\":\"ES256\",\"jwk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{{ b64urlraw(slice(hpke_public(\"p256\", key), \"1\", \"32\")) }}\",\"y\":\"{{ b64urlraw(slice(hpke_public(\"p256\", key), \"33\", \"32\")) }}\"}}"},
  {"do": "send", "request": {"from": "fixed", "method": "HEAD", "path": "/acme/new-nonce"}},
  {"do": "receive", "capture": [{"source": {"from": "header", "name": "Replay-Nonce"}, "into": {"kind": "temp", "name": "nonce1", "secret": false}}]},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/acme/new-account"},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/jose+json"},
    {"target": {"kind": "body"}, "template": "{\"protected\":\"{{ b64urlraw(json_set(json_set(acme_jwk, \"nonce\", nonce1), \"url\", \"https://\" + $host + $pathname)) }}\",\"payload\":\"eyJvbmx5UmV0dXJuRXhpc3RpbmciOnRydWV9\",\"signature\":\"{{ b64urlraw(p256_sign(key, b64urlraw(json_set(json_set(acme_jwk, \"nonce\", nonce1), \"url\", \"https://\" + $host + $pathname)) + \".eyJvbmx5UmV0dXJuRXhpc3RpbmciOnRydWV9\")) }}\"}"}]},
  {"do": "receive", "capture": [
    {"source": {"from": "header", "name": "Location"}, "into": {"kind": "temp", "name": "kid", "secret": false}},
    {"source": {"from": "header", "name": "Replay-Nonce"}, "into": {"kind": "temp", "name": "nonce2", "secret": false}}]},
  {"do": "send", "request": {"from": "caller", "methods": ["POST"],
                             "paths": ["/acme/new-order", "/acme/order/*", "/acme/authz/*", "/acme/chall/*", "/acme/finalize/*", "/acme/cert/*"]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/jose+json"},
    {"target": {"kind": "body"}, "template": "{\"protected\":\"{{ b64urlraw(json_set(json_set(json_set(json_set(\"{}\", \"alg\", \"ES256\"), \"kid\", kid), \"nonce\", nonce2), \"url\", \"https://\" + $host + $pathname)) }}\",\"payload\":\"{{ b64urlraw($body) }}\",\"signature\":\"{{ b64urlraw(p256_sign(key, b64urlraw(json_set(json_set(json_set(json_set(\"{}\", \"alg\", \"ES256\"), \"kid\", kid), \"nonce\", nonce2), \"url\", \"https://\" + $host + $pathname)) + \".\" + b64urlraw($body))) }}\"}"}]},
  {"do": "return", "response": {"headers": ["Location", "Replay-Nonce"], "body": "all"}}
 ]}
```

`eyJvbmx5UmV0dXJuRXhpc3RpbmciOnRydWV9` is `{"onlyReturnExisting":true}`; an empty caller
body is a POST-as-GET (an empty `payload`). Other JWS algorithms change the signature
function: `p384_sign` (ES384), `ed25519_sign` (EdDSA, its JWK `x` from
`ed25519_public(key)`), `rsa_sign_pkcs1("sha256", ...)` (RS256),
`rsa_sign_pss` (PS256 to PS512), `hmac_sha256` (HS256).

### JWE (RFC 7516)

A card number sealed into a compact JWE for the server's RSA key, RSA-OAEP-256 with
A256GCM. The content key and IV are computed once, so the key the server unwraps is the one
that encrypted; the AAD is the encoded header (RFC 7516 section 5.1, step 14):

```json
{"name": "jwe-rsa",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "compute", "into": "cek", "template": "{{ random(\"32\") }}"},
  {"do": "compute", "into": "iv", "template": "{{ random(\"12\") }}"},
  {"do": "compute", "into": "head", "template": "{{ b64urlraw(json_set(json_set(\"{}\", \"alg\", \"RSA-OAEP-256\"), \"enc\", \"A256GCM\")) }}"},
  {"do": "compute", "into": "plaintext", "template": "{{ json_set(\"{}\", \"number\", card_number) }}"},
  {"do": "compute", "into": "sealed", "template": "{{ aes_gcm_encrypt(cek, iv, plaintext, head) }}"},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/v1/cards"},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/json"},
    {"target": {"kind": "body"}, "template": "{\"card\":\"{{ head + \".\" + b64urlraw(rsa_encrypt_oaep(\"sha256\", pem(server_key), cek)) + \".\" + b64urlraw(iv) + \".\" + b64urlraw(slice(sealed, \"0\", len(plaintext))) + \".\" + b64urlraw(slice(sealed, len(plaintext), \"16\")) }}\"}"}]},
  {"do": "return", "response": {"body": {"json": ["/token"]}}}
 ]}
```

ECDH-ES+A128KW with A128GCM: the operation's ephemeral P-256 key is the `epk`, Concat KDF
(RFC 7518 section 4.6.2, no `apu` or `apv`) gives the key that wraps the content key:

```json
{"name": "jwe-ecdh",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "compute", "into": "cek", "template": "{{ random(\"16\") }}"},
  {"do": "compute", "into": "iv", "template": "{{ random(\"12\") }}"},
  {"do": "compute", "into": "header", "template": "{\"alg\":\"ECDH-ES+A128KW\",\"enc\":\"A128GCM\",\"epk\":{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{{ b64urlraw(slice(ecdh_public(\"p256\"), \"1\", \"32\")) }}\",\"y\":\"{{ b64urlraw(slice(ecdh_public(\"p256\"), \"33\", \"32\")) }}\"}}"},
  {"do": "compute", "into": "head", "template": "{{ b64urlraw(header) }}"},
  {"do": "compute", "into": "kek", "template": "{{ concat_kdf(\"sha256\", ecdh(\"p256\", recipient), be32(len(\"ECDH-ES+A128KW\")) + \"ECDH-ES+A128KW\" + be32(\"0\") + be32(\"0\") + be32(\"128\"), \"16\") }}"},
  {"do": "compute", "into": "plaintext", "template": "{{ json_set(\"{}\", \"number\", card_number) }}"},
  {"do": "compute", "into": "sealed", "template": "{{ aes_gcm_encrypt(cek, iv, plaintext, head) }}"},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/v1/cards"},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/json"},
    {"target": {"kind": "body"}, "template": "{\"card\":\"{{ head + \".\" + b64urlraw(aes_kw_wrap(kek, cek)) + \".\" + b64urlraw(iv) + \".\" + b64urlraw(slice(sealed, \"0\", len(plaintext))) + \".\" + b64urlraw(slice(sealed, len(plaintext), \"16\")) }}\"}"}]},
  {"do": "return", "response": {"body": {"json": ["/token"]}}}
 ]}
```

`dir` with A256GCM under a shared key the caller never sees, over the caller's own body (the
IV is the request's `$nonce`, the same in every place of one request):

```json
{"name": "jwe-dir",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "compute", "into": "head", "template": "{{ b64urlraw(json_set(json_set(\"{}\", \"alg\", \"dir\"), \"enc\", \"A256GCM\")) }}"},
  {"do": "send", "request": {"from": "caller", "methods": ["POST"], "paths": ["/v1/messages"]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/jose"},
    {"target": {"kind": "body"}, "template": "{{ head + \"..\" + b64urlraw(slice(hexdecode($nonce), \"0\", \"12\")) + \".\" + b64urlraw(slice(aes_gcm_encrypt(secret, slice(hexdecode($nonce), \"0\", \"12\"), $body, head), \"0\", len($body))) + \".\" + b64urlraw(slice(aes_gcm_encrypt(secret, slice(hexdecode($nonce), \"0\", \"12\"), $body, head), len($body), \"16\")) }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

A plaintext that mixes the caller's bytes with a secret (`json_set($body, "number",
card_number)`) is refused: the ciphertext is then both tainted and controlled, and `slice`
cuts no such value (rule 2), so the ciphertext and the tag cannot be separated by it. Such a
JWE takes `aead_ciphertext` and `aead_tag` instead (`jwe-mixed` in
[Request components, AEAD parts and public keys](#request-components-aead-parts-and-public-keys)).

### Client authentication by JWT (RFC 7523)

`private_key_jwt`: a client credentials grant with an RS256 assertion; the access token is
sealed into the record and never returned:

```json
{"name": "client-assertion",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "auth.example.com", "port": 443}]},
  {"do": "compute", "into": "assertion_head", "template": "{{ b64urlraw(json_set(json_set(\"{}\", \"alg\", \"RS256\"), \"typ\", \"JWT\")) }}"},
  {"do": "compute", "into": "assertion_claims", "template": "{{ b64urlraw(json_set_number(json_set_number(json_set(json_set(json_set(json_set(\"{}\", \"iss\", client_id), \"sub\", client_id), \"aud\", \"https://auth.example.com/oauth2/token\"), \"jti\", $nonce), \"iat\", $unix), \"exp\", add($unix, \"300\"))) }}"},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/oauth2/token"},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/x-www-form-urlencoded"},
    {"target": {"kind": "body"}, "template": "grant_type=client_credentials&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion={{ assertion_head + \".\" + assertion_claims + \".\" + b64urlraw(rsa_sign_pkcs1(\"sha256\", pem(key), assertion_head + \".\" + assertion_claims)) }}"}]},
  {"do": "receive", "capture": [{"source": {"from": "json", "pointer": "/access_token"}, "into": {"kind": "field", "name": "access_token"}}]},
  {"do": "return", "response": {"body": {"json": ["/token_type", "/expires_in"]}}}
 ]}
```

`client_secret_jwt` is the same operation with `"alg"` `HS256` and
`hmac_sha256(secret, assertion_head + "." + assertion_claims)` as the signature.

### SAML login through the identity provider's form

The node as the user's browser: the service provider's redirect, the identity provider's
login form (its CSRF token read by `html`), the auto-posting form that carries the
`SAMLResponse` (captured as a secret temporary), and the service provider's session cookie
sealed into the record. `regex` reads bodies only, so the parameters of the redirect's
`Location` are cut with `between`, in the order the service provider writes them:

```json
{"name": "saml-login",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "sp.example.com", "port": 443}, {"host": "idp.example.com", "port": 443}]},
  {"do": "send", "request": {"from": "fixed", "method": "GET", "path": "/login", "destination": {"host": "sp.example.com", "port": 443}}},
  {"do": "receive", "capture": [{"source": {"from": "header", "name": "Location"}, "into": {"kind": "temp", "name": "sso_url", "secret": false}}]},
  {"do": "send", "request": {"from": "fixed", "method": "GET", "path": "/sso", "destination": {"host": "idp.example.com", "port": 443}},
   "inject": [
    {"target": {"kind": "query", "name": "SAMLRequest"}, "template": "{{ pctdecode(between(sso_url, \"SAMLRequest=\", \"&\")) }}"},
    {"target": {"kind": "query", "name": "RelayState"}, "template": "{{ pctdecode(between(sso_url, \"RelayState=\", \"\")) }}"}]},
  {"do": "receive", "capture": [
    {"source": {"from": "html", "selector": "input[name=csrf]", "attribute": "value"}, "into": {"kind": "temp", "name": "csrf", "secret": false}},
    {"source": {"from": "cookie", "name": "idp"}, "into": {"kind": "temp", "name": "idp_cookie", "secret": true}}]},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/login", "destination": {"host": "idp.example.com", "port": 443}},
   "inject": [
    {"target": {"kind": "header", "name": "Cookie"}, "template": "idp={{ idp_cookie }}"},
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/x-www-form-urlencoded"},
    {"target": {"kind": "body"}, "template": "username={{ pct(user) }}&password={{ pct(password) }}&csrf={{ pct(csrf) }}"}]},
  {"do": "receive", "capture": [
    {"source": {"from": "html", "selector": "input[name=SAMLResponse]", "attribute": "value"}, "into": {"kind": "temp", "name": "saml_response", "secret": true}},
    {"source": {"from": "html", "selector": "input[name=RelayState]", "attribute": "value"}, "into": {"kind": "temp", "name": "relay_back", "secret": false}}]},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/acs", "destination": {"host": "sp.example.com", "port": 443}},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/x-www-form-urlencoded"},
    {"target": {"kind": "body"}, "template": "SAMLResponse={{ pct(saml_response) }}&RelayState={{ pct(relay_back) }}"}]},
  {"do": "receive", "capture": [{"source": {"from": "cookie", "name": "sp_session"}, "into": {"kind": "field", "name": "web_session"}}]},
  {"do": "return"}
 ]}
```

An OpenID Connect login through a form is the same steps, with the authorization code
captured from the redirect and redeemed by `client-assertion`'s request. Signing a SAML
message as a service provider is the `saml-redirect`, `saml-redirect-ecdsa` and `saml-post`
operations of [Compression and XML](#compression-and-xml).

## Converting a policy

`credentials policy upgrade old.json --out new.json` (or
`engine::policy::legacy::upgrade_json`, or `upgrade_policy` of the `client` crate) reads a
policy of the old format, signed or not, and writes the step language, with notes (on stderr)
for what it narrowed:

| Old | New |
| --- | --- |
| `{"kind": "http", destinations, methods, paths, caller_headers, identity, steps}` | `open` (https) with the destinations and identity; for each step a `send` (the caller's request with `methods`, the paths as templates and `caller_headers` as `headers`, or the fixed request) and, when it captures, a `receive`; then `{"do": "return"}`. |
| `{"kind": "stream", destinations, identity, script}` | `open` (tls); `send` for each script `send`, `receive` for each `expect`; then `{"do": "return"}` (no relay). |
| `{"kind": "derive", template}` | `{"do": "return", "template": ...}`, with `"input": {"raw": {}}` when the template reads `$input`. |

The result returns the status only, takes no caller query parameter, relays no stream
exchange and accepts any input where it did before (flagged). A caller path parameter that
the old format let the caller place anywhere has to be written by the owner as a `{name}`
segment of a template: until then the converted policy does not validate. Read the summary,
widen what is needed, and **sign the result again**.

## Templates

`{{ ... }}` holds one expression: a name, a `$variable`, a `"string"` (escapes `\n \r \t \0 \" \\`),
a function call, or several joined with `+`. Text outside `{{ }}` is copied, so JSON bodies
with nested braces work. A template is at most 8 KiB, 512 nodes and 24 levels deep.

| Variable | Value | Where |
| --- | --- | --- |
| `$method` `$host` `$path` `$pathname` `$query` `$body` | The request as it is sent: path parameters filled, injected query parameters appended, the injected body; never the reading injection's own target ([Injection order](#injection-order)) | HTTPS `send` injections |
| `$unix` `$unix_ms` | The node's clock | everywhere |
| `$nonce` | 32 random hex characters, the same throughout one request (or TLS send, or operation with no connection) | everywhere |
| `$boundary` | A random multipart boundary | HTTPS `send` injections |
| `$input` | The caller's input, after its schema | operations with no connection |
| `$port` `$scheme` `$authority` `$target_uri` | The destination port in decimal; `https`; the host in lowercase, then `:` and the port unless it is 443 (RFC 9421 `@authority`); `https://` + `$authority` + `$path` (`@target-uri`) | HTTPS `send` injections |
| `$header("name")` | The header of that name as it is sent, the caller's or an injected one (case does not matter), as RFC 9110 section 5.3 combines field lines: each value without the spaces and tabs around it, joined by `, `; empty when there is none | HTTPS `send` injections, for a header the `send` injects or (a `send` that takes the caller's request) its contract lists |
| `$query_param("name")` | The query parameter as it is sent, the caller's or an injected one, as RFC 9421 section 2.2.8 (`@query-param`) normalizes it: parsed as `application/x-www-form-urlencoded` (`+` is a space) and percent-encoded again, so a space is `%20`; the name is written encoded the same way; empty when absent | as `$header`, for a parameter the `send` injects or its contract lists |

TLS sends and identities can read `$host`, `$unix`, `$unix_ms` and `$nonce`; `compute` on a
connection reads `$unix`, `$unix_ms` and `$nonce`, and with no connection what the `return`
reads.

| Group | Functions |
| --- | --- |
| Encoding | `b64` `b64raw` `b64url` `b64urlraw` `b64decode` `b32decode` `hex` `hexdecode` `pct` `pctdecode` `json` `pem` |
| Text | `upper` `lower` `trim` `replace(text, from, to)` `json_set(object, key, value)` `json_set_number(object, key, integer)` `canonical_query` `time(unix, format)` `len` `xor(a, b)` `slice(value, start, length)` `between(value, start, end)` |
| Numbers | `add(a, b)` (signed 64-bit decimal); fixed-width encoders of a decimal number: `u8`, `be16` `be32` `be64`, `le16` `le32` `le64`; their inverse, 1 to 8 bytes read as a decimal number: `uint_be(value)` `uint_le(value)` |
| Parameter lists | `sorted_params(list, ...)`: 1 to 8 form-encoded lists, decoded, encoded again (RFC 3986), sorted and joined (RFC 5849 section 3.4.1.3.2) |
| UTF-16 | `utf16le(text)` `utf16be(text)` (no byte order mark) |
| Random | `random(n)`: n fresh bytes (1 to 1024), new at every call |
| Hash and MAC | `md4` `md5` `sha1` `sha256` `sha384` `sha512` `sha512_256` `keccak256` `sha3_224` `sha3_256` `sha3_384` `sha3_512` `shake128(msg, length)` `shake256(msg, length)` `turboshake128(msg, domain, length)` `turboshake256(msg, domain, length)` `kt128(msg, customization, length)` `kt256(msg, customization, length)` `hmac_md5(key, msg)` `hmac_sha1` `hmac_sha256` `hmac_sha384` `hmac_sha512` `aes_cmac(key, msg)` `aes_cbc_mac(key, msg)` `pbkdf2(hash, password, salt, rounds[, length])` `pbkdf2_sha256(password, salt, rounds[, length])` `totp(seed[, digits[, period]])` |
| Key derivation | `hkdf(hash, ikm, salt, info, length)` `hkdf_expand(hash, prk, info, length)` `concat_kdf(hash, z, other_info, length)` `kbkdf_counter(hash, key, fixed_input, length)` `kbkdf_ec_key(curve, hash, key, fixed_prefix, fixed_suffix)` (an EC private key from SP 800-108 candidates, FIPS 186-5 A.2.2) `nfold(value, bits)` `kerberos_dk(key, constant)` |
| Signature | `ed25519_sign(key, msg)` `ed448_sign(key, msg[, context])` `p256_sign` `p256_sign_der` `p384_sign` `p521_sign` `k256_sign` `k256_sign_recoverable(key, digest32)` `ecdsa_sign_prehash(curve, key, digest)` `rsa_sign_pkcs1(hash, key, msg)` `rsa_sign_pss(hash, key, msg)` `rsa_sign_pkcs1_sha256(key, msg)` `rsa_sign_pss_sha256(key, msg)` `dsa_sign(hash, key, msg)` `dsa_sign_der(hash, key, msg)` `mldsa_sign(level, seed, msg[, context])` `mldsa_public(level, seed)` `sm2_sign(key, msg[, id])` |
| Key agreement | `ecdh(curve, peer_public[, private])` `ecdh_public(curve)` |
| HPKE (RFC 9180) | `hpke_seal(suite, mode, recipient_public, info, aad, plaintext[, psk, psk_id][, sender_private])` `hpke_open(suite, mode, recipient_private, enc, info, aad, ciphertext[, psk, psk_id][, sender_public])` `hpke_export(suite, mode, recipient_public, info, context, length[, ...])` `hpke_receiver_export(suite, mode, recipient_private, enc, info, context, length[, ...])` `hpke_public(kem, private)` `hpke_derive_key(kem, ikm)` |
| TLS channel binding | `tls_exporter(label, context, length)` (only in a TLS `send`) |
| Encryption | `aes_gcm_encrypt(key, nonce12, msg[, aad])` `aes_cbc_encrypt(key, iv16, msg)` `aes_cbc_hmac_encrypt(key, iv16, msg[, aad])` `aes_ccm_encrypt(key, nonce, tag_length, msg[, aad])` `aes_eax_encrypt(key, nonce16, msg[, aad])` `aes_cts_encrypt(key, iv16, msg)` `chacha20_poly1305_encrypt(key32, nonce12, msg[, aad])` `rsa_encrypt_oaep(hash, public_key, msg)` `rsa_encrypt_pkcs1(public_key, msg)` |
| Key wrapping | `aes_kw_wrap(kek, key)` `aes_kwp_wrap(kek, key)` |
| AEAD parts | `aead_ciphertext(encryption)` `aead_tag(encryption)`, around an AEAD call written in place |
| Public keys | `ed25519_public(key)` `ed448_public(key)` `ecdsa_public(curve, key)` `rsa_public(form, key)` |
| CBOR | `cbor_int(n)` `cbor_bytes(value)` `cbor_text(value)` `cbor_array(item, ...)` `cbor_map(key, value, ...)` `cbor_tag(number, item)` |
| Compression | `deflate(value)` `inflate(value)` (RFC 1951) `zlib_deflate` `zlib_inflate` (RFC 1950) `gzip_deflate` `gzip_inflate` (RFC 1952) |
| XML | `xml_c14n(algorithm, document[, inclusive_prefixes])` (Canonical XML 1.0 and 1.1, Exclusive XML Canonicalization 1.0) `xml_escape(text)` |
| SRP-6a | `srp_public(group, private)` `srp_x(hash, salt, identity, password)` `srp_u(group, hash, A, B)` `srp_premaster(group, hash, x, private, B)` `srp_m1(group, hash, identity, salt, A, B, K)` `srp_verify(hash, A, M1, K, M2)` (RFC 2945, RFC 5054 groups) |
| OpenPGP | `pgp_packet(type, body)` `pgp_subpacket(type, body)` `pgp_mpi(value)` `pgp_armor(label, data[, "crc24"])` (RFC 9580) |

Keys are raw bytes or PKCS#8 DER (PKCS#1 DER for RSA); use `pem(...)` to read a PEM field.
Hash names are `sha1`, `sha256`, `sha384` and `sha512`: `pbkdf2` and `rsa_sign_pkcs1` take all
four, `rsa_sign_pss` the last three (salt of the digest length), `rsa_encrypt_oaep` all four
(MGF1 with the same hash, empty label). `pbkdf2` gives the digest length by default and at most
64 bytes. AES-GCM takes 16-, 24- and 32-byte keys. RSA public keys are SubjectPublicKeyInfo or
PKCS#1 `RSAPublicKey` DER, 1024 to 8192 bits; RSA signatures with SHA-256, -384 and -512 use
ring, the SHA-1 PKCS#1 v1.5 signature and the encryptions use RustCrypto `rsa`.

The second group of families (`docs/design.md` section 8d), each checked against published
vectors (`crates/engine/src/vectors_families.rs` names the source of each):

- SHA-3 (FIPS 202): `sha3_*` are digests; `shake128` and `shake256` give `length` bytes, 1 to
  8192.
- KDFs take `sha256`, `sha384` or `sha512` and a `length` in bytes. `hkdf` is RFC 5869 (an
  empty salt is a zero salt; at most 255 blocks); `hkdf_expand` is its expand step alone from
  a PRK. `concat_kdf` is the single-step KDF of NIST SP 800-56A, `H([i]32 || z || other_info)`,
  as JOSE and COSE ECDH-ES use it: the template builds `other_info` (for JOSE, `be32(len(x)) +
  x` for the algorithm and both party infos, then `be32` of the key length in bits).
  `kbkdf_counter` is the counter mode of NIST SP 800-108 with HMAC: `HMAC(key, [i]32 ||
  fixed_input)`; the template builds the fixed input, usually `label + "\0" + context +
  be32(bits)` (Kerberos, RFC 8009: `label + "\0" + be32(bits)`). Both KDFs give at most 8192
  bytes.
- Kerberos (RFC 3961, RFC 3962): `nfold(value, bits)` is n-fold to a multiple of 8 bits;
  `kerberos_dk(key, constant)` is DK for AES keys (16 or 32 bytes), the constant n-folded to
  one block when it is not one already. String-to-key for AES is
  `kerberos_dk(pbkdf2("sha1", password, salt, rounds, "16"), "kerberos")` (32 for AES-256);
  a key usage constant (RFC 3961 section 5.3) is `be32(usage) + hexdecode("aa")` for Ke,
  `"99"` for Kc and `"55"` for Ki.
- AES modes take 16-, 24- or 32-byte keys and return the ciphertext followed by the tag.
  `aes_ccm_encrypt` (NIST SP 800-38C) takes a 7- to 13-byte nonce (the length field is 15
  minus it) and an even tag of 4 to 16 bytes, so COSE's AES-CCM-16-64-128 is nonce 13, tag 8.
  `aes_cbc_hmac_encrypt` is RFC 7518 section 5.2 with a 32-, 48- or 64-byte key (A128CBC-HS256,
  A192CBC-HS384, A256CBC-HS512) and a tag of half the key. `aes_eax_encrypt` takes a 16-byte
  nonce and gives a 16-byte tag. `aes_cts_encrypt` is CBC with ciphertext stealing as Kerberos
  uses it (CBC-CS3, RFC 3962), for messages of at least 16 bytes. `aes_cmac` is RFC 4493;
  `aes_cbc_mac` is CBC-MAC with a zero IV and zero padding (16 bytes; cut it with `slice`).
  `aes_kw_wrap` is RFC 3394 (a key of 16 or more bytes, a multiple of 8), `aes_kwp_wrap`
  RFC 5649 (any length).
- `ed448_sign` is Ed448 (RFC 8032) with an optional context of up to 255 bytes; the key is the
  57-byte secret or PKCS#8 DER. `ecdsa_sign_prehash(curve, key, digest)` signs a digest the
  template computed (16 to 64 bytes) on `p256`, `p384`, `p521`, `k256`, or the brainpool
  curves `bp256` and `bp384` (RFC 5639; COSE ESB256 and ESB384 sign the SHA-256 and SHA-384
  of the structure), with the RFC 6979 nonce, `r || s`. `dsa_sign` and `dsa_sign_der` are DSA (FIPS 186-4) with `sha1`, `sha256`,
  `sha384` or `sha512` and the RFC 6979 nonce, `r || s` (each as long as q) or DER; the key is
  PKCS#8 DER.
- `mldsa_sign(level, seed, msg[, context])` is ML-DSA (FIPS 204) with the parameter set `44`,
  `65` or `87` and a context of up to 255 bytes, hedged (32 fresh random bytes per
  signature, the default of FIPS 204: the deterministic variant would sign the same message
  the same way, which fault attacks use). The key is the 32-byte seed of key generation, the
  private key form of the JOSE, COSE and LAMPS drafts. `mldsa_public(level, seed)` is its
  encoded public key (1312, 1952 or 2592 bytes).
- `sm2_sign(key, msg[, id])` is SM2 with SM3 (GB/T 32918.2, RFC 8998): the SM3 of
  `Z_A || msg` signed with an RFC 6979 nonce, `r || s`; the identifier is
  `1234567812345678` unless given. The key is the 32-byte scalar or PKCS#8 DER.

`slice` counts bytes from 0 and fails when the range is outside the value. `between` fails when
a delimiter is missing; an empty `start` means the beginning, an empty `end` the end.
`json_set_number` writes the integer unquoted (`-?(0|[1-9][0-9]*)`, at most 20 characters).
`add` fails on overflow, the fixed-width encoders on a number that does not fit.

#### Key agreement

`ecdh(curve, peer_public)` is the shared secret of the peer's public key and the **ephemeral**
key of the operation on `curve` (`p256`, `p384`, `p521`, `x25519` or `x448`): the x-coordinate
for the NIST curves (the peer key in SEC1 form, compressed or not), the 32 bytes of X25519 or
the 56 of X448 (an all-zero result, from a low-order point, fails). `ecdh_public(curve)` is that ephemeral key's public
key: SEC1 uncompressed for the NIST curves, 32 bytes for X25519, 56 for X448. The node makes one ephemeral
key pair per curve and operation, the first time either function asks for it, and erases it
when the operation ends; every step and template of the operation sees the same pair, the
private key never leaves the node, and the next operation has a new one. With a third
argument, `ecdh(curve, peer_public, private)` uses a static private key instead (a field: the
raw scalar or PKCS#8 DER for NIST curves, 32 raw bytes for X25519, 56 for X448). A key
agreement counts as a signature in the budget, and so does each `ed448_sign`,
`ecdsa_sign_prehash`, `dsa_sign`, `dsa_sign_der`, `mldsa_sign`, `mldsa_public`, `sm2_sign`
and HPKE call (but `hpke_derive_key`).

The shared secret is a secret (tainted), the public key is not. For a fresh IV or nonce that
must appear twice (in the encryption and next to the ciphertext), use `hexdecode($nonce)`
(16 bytes), which is the same everywhere in one request; `random(n)` is new at every call.

An envelope that encrypts a password to a server's P-256 key, composed from these:

```text
{{ b64(aes_cbc_encrypt(sha256(hex(ecdh("p256", hexdecode(between(keys, ",", ""))))),
                       hexdecode($nonce),
                       u8(len(session)) + session + u8(len(user)) + user + u8(len(password)) + password))
   + "," + b64(hexdecode($nonce)) + "," + hex(ecdh_public("p256")) + "," + session }}
```

(`keys` is a public temp captured as `session,server-public-key-hex`, `session` a second
capture of its first part.)

#### CBOR

The `cbor_*` functions write RFC 8949 in its deterministic form (section 4.2.1): shortest
heads, definite lengths, map keys sorted by their encoded bytes and never repeated. Each
returns one encoded item; `cbor_array`, `cbor_map` and `cbor_tag` take encoded items (up to
32 arguments, so 16 map pairs) and refuse an argument that is not exactly one well-formed,
deterministic item. Simple values are literals: `hexdecode("f4")`, `hexdecode("f5")` and
`hexdecode("f6")` are false, true and null. Floating-point numbers are refused. A `COSE_Sign1` with EdDSA over the caller's payload:

```text
{{ cbor_tag("18", cbor_array(cbor_bytes(cbor_map(cbor_int("1"), cbor_int("-8"))), cbor_map(),
     cbor_bytes($input),
     cbor_bytes(ed448_sign(key, cbor_array(cbor_text("Signature1"),
       cbor_bytes(cbor_map(cbor_int("1"), cbor_int("-8"))), cbor_bytes(""), cbor_bytes($input)))))) }}
```

`COSE_Mac0` and `COSE_Encrypt0` are the same shape with `MAC_structure` and `Enc_structure`
(tags 17 and 16).

#### HPKE

`hpke_*` are RFC 9180 single-shot HPKE (section 6), checked against the RFC's vectors
(`crates/engine/tests/fixtures/vectors/README.md`). `suite` is `kem,kdf,aead`: the KEM is
`p256`, `p384`, `p521`, `x25519` or `x448` (DHKEM with the HKDF of its curve), the KDF
`sha256`, `sha384` or `sha512`, the AEAD `aes128gcm`, `aes256gcm`, `chacha20poly1305` or
`export` (export only: `hpke_seal` and `hpke_open` refuse it). `mode` is `base`, `psk`,
`auth` or `auth_psk`; the PSK modes take `psk` and `psk_id` after the fixed arguments, the
auth modes then the sender's private key (sending) or public key (receiving). Public keys
are the serialized KEM keys (SEC1 uncompressed for the NIST curves), private keys the raw
scalar or the 32 or 56 bytes of X25519 and X448.

- `hpke_seal` gives `enc || ciphertext`, with a fresh ephemeral key at each call (no
  ephemeral key can be given: a fixed one would reuse a nonce). It counts as a signature in
  the budget, like every HPKE call.
- `hpke_open` gives the plaintext; it fails when the tag does not verify.
- `hpke_export` gives `enc || secret` (the `length`-byte exported secret, 1 to 8192, after
  the `enc` the receiver needs); `hpke_receiver_export` gives the secret on the receiving
  side.
- `hpke_public(kem, private)` is the public key of a private key, `hpke_derive_key(kem, ikm)`
  the private key of `DeriveKeyPair` (section 7.1.3) from at least 32 bytes of `ikm`.

Choices the RFC leaves open, made the stricter way: a PSK is at least 32 bytes and its id is
not empty (section 5.1.2 asks for 32 bytes of entropy; a short PSK would be guessable from a
recorded `enc`), and `hpke_derive_key` takes at least 32 bytes (section 7.1.3 asks for as
many as the private key).

#### TurboSHAKE and KangarooTwelve

`turboshake128` and `turboshake256` are RFC 9861 TurboSHAKE with the domain byte `domain` (a
decimal number, 1 to 127, fixed by the policy) and `length` bytes of output, 1 to 8192.
`kt128` and `kt256` are KangarooTwelve (KT128, KT256) with a customization string (empty
for none). They are plain hashes (rule 3).

#### TLS channel binding

`tls_exporter(label, context, length)` is the keying material exported from the TLS
connection of the operation (RFC 8446 section 7.5), `length` bytes, 1 to 8192. Over
TLS 1.2 it fails: rustls does not report whether the extended master secret (RFC 7627) was
agreed, and without it an exporter does not bind the connection (RFC 9266 section 3). RFC 9266's `tls-exporter` binding is
`tls_exporter("EXPORTER-Channel-Binding", "", "32")`. It is rendered after the handshake, so
it is available only in the template of a `send` of a `tls` connection; anywhere else
(a `compute`, an HTTPS request, a derivation) the policy is refused at signing. The value is
a secret (tainted), known to the node and the server only.

`tls-unique` (RFC 5929) is not offered: it reads the first Finished message, which rustls does
not expose, it is undefined for TLS 1.3, and RFC 9266 replaces it with the exporter.
`tls-server-end-point` and an exporter inside an HTTPS request are not offered yet: the
request is rendered before its connection exists (`docs/design.md`, Appendix A).

#### Request components, AEAD parts and public keys

A signature can cover what the caller sends. `$header("name")` and `$query_param("name")`
read the caller's request; the name is a string literal, so the analysis knows each value a
template reads, and signing refuses a name the `send`'s contract does not list (a caller
cannot send a header outside its contract, so it cannot put one into a signature base
either) and any use outside the injections of a `send` that takes the caller's request.
Their values are chosen by the caller, like `$body`: *controlled* and not secret. The RFC 9421
derived components are `$method` (`@method`), `$target_uri` (`@target-uri`), `$authority`
(`@authority`), `$scheme` (`@scheme`), `$path` (`@request-target`), `$pathname` (`@path`),
`"?" + $query` (`@query`) and `$query_param("name")` (`@query-param`); a header field is
`$header("name")`. Each reads the request as it is sent, with what the policy injects in place
([Injection order](#injection-order)); before, `$path` and `$pathname` were the path before
path parameters were filled, and injected headers and query parameters were not readable.

The caller's request signed over its method, target URI, authority (port 8443 here), one
query parameter, two of its headers and the digest of its body:

```json
{"name": "signed-call-headers",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 8443}]},
  {"do": "compute", "into": "sig_params", "template": "(\"@method\" \"@target-uri\" \"@authority\" \"@query-param\";name=\"page\" \"content-type\" \"content-digest\" \"idempotency-key\");created={{ $unix }};keyid=\"client-1\";alg=\"ed25519\""},
  {"do": "send", "request": {"from": "caller", "methods": ["GET", "POST"], "paths": ["/v1/**"], "headers": ["Content-Type", "Idempotency-Key"], "query": [{"name": "page", "pattern": "[0-9]{1,4}"}]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Digest"}, "template": "sha-256=:{{ b64(sha256($body)) }}:"},
    {"target": {"kind": "header", "name": "Signature-Input"}, "template": "sig1={{ sig_params }}"},
    {"target": {"kind": "header", "name": "Signature"}, "template": "sig1=:{{ b64(ed25519_sign(key, \"\\\"@method\\\": \" + $method + \"\\n\\\"@target-uri\\\": \" + $target_uri + \"\\n\\\"@authority\\\": \" + $authority + \"\\n\\\"@query-param\\\";name=\\\"page\\\": \" + $query_param(\"page\") + \"\\n\\\"content-type\\\": \" + $header(\"content-type\") + \"\\n\\\"content-digest\\\": sha-256=:\" + b64(sha256($body)) + \":\\n\\\"idempotency-key\\\": \" + $header(\"idempotency-key\") + \"\\n\\\"@signature-params\\\": \" + sig_params)) }}:"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

Hawk over the caller's content type (its media type without parameters, in lowercase, as
Hawk normalizes it) and the port from `$port`:

```json
{"name": "hawk-call-headers",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 8000}]},
  {"do": "send", "request": {"from": "caller", "methods": ["GET", "POST"], "paths": ["/v1/**"], "headers": ["Content-Type"]},
   "inject": [
    {"target": {"kind": "header", "name": "Authorization"}, "template": "Hawk id=\"{{ user }}\", ts=\"{{ $unix }}\", nonce=\"{{ $nonce }}\", hash=\"{{ b64(sha256(\"hawk.1.payload\\n\" + lower(trim(between($header(\"content-type\") + \";\", \"\", \";\"))) + \"\\n\" + $body + \"\\n\")) }}\", mac=\"{{ b64(hmac_sha256(secret, \"hawk.1.header\\n\" + $unix + \"\\n\" + $nonce + \"\\n\" + $method + \"\\n\" + $path + \"\\n\" + $host + \"\\n\" + $port + \"\\n\" + b64(sha256(\"hawk.1.payload\\n\" + lower(trim(between($header(\"content-type\") + \";\", \"\", \";\"))) + \"\\n\" + $body + \"\\n\")) + \"\\n\\n\")) }}\""}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

`aead_ciphertext(...)` and `aead_tag(...)` take an AEAD call written in place
(`aes_gcm_encrypt`, `chacha20_poly1305_encrypt`, `aes_cbc_hmac_encrypt`, `aes_ccm_encrypt`,
`aes_eax_encrypt`; anything else is refused) and give its ciphertext and its tag: the tag is
the last 16 bytes, the CCM tag length, or half the AES-CBC-HMAC key. Each part has exactly the
properties of the encryption. The encryption is deterministic, so the two calls agree when
the key and nonce are computed once (a `compute` name, or `$nonce`). This is what a JWE
whose plaintext mixes the caller's bytes with a secret needs: `slice` cannot cut such a value
(rule 2), and should not, since a cut at a length the caller chooses would select a piece of
the secret; the parts cut where the algorithm puts the tag, and each covers the whole
message. A card number added to the caller's JSON, sealed for the server's RSA key
(RSA-OAEP-256, A256GCM):

```json
{"name": "jwe-mixed",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "compute", "into": "cek", "template": "{{ random(\"32\") }}"},
  {"do": "compute", "into": "iv", "template": "{{ random(\"12\") }}"},
  {"do": "compute", "into": "head", "template": "{{ b64urlraw(json_set(json_set(\"{}\", \"alg\", \"RSA-OAEP-256\"), \"enc\", \"A256GCM\")) }}"},
  {"do": "send", "request": {"from": "caller", "methods": ["POST"], "paths": ["/v1/payments"]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/jose"},
    {"target": {"kind": "body"}, "template": "{{ head + \".\" + b64urlraw(rsa_encrypt_oaep(\"sha256\", pem(server_key), cek)) + \".\" + b64urlraw(iv) + \".\" + b64urlraw(aead_ciphertext(aes_gcm_encrypt(cek, iv, json_set($body, \"card\", card_number), head))) + \".\" + b64urlraw(aead_tag(aes_gcm_encrypt(cek, iv, json_set($body, \"card\", card_number), head))) }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

The public key of a signing key comes from the private key, so a JWK needs no separate
field: `ed25519_public(key)` (32 bytes) and `ed448_public(key)` (57) for raw or PKCS#8 keys,
`ecdsa_public(curve, key)` (SEC1 uncompressed; `x` and `y` are the two halves after the first
byte) on `p256`, `p384`, `p521`, `k256`, `bp256`, `bp384` and `sm2`, and `rsa_public(form,
key)` with `form` `n` or `e` (the JWK members, big-endian without leading zeros), `spki` or
`pkcs1` (DER). Each is one-way, like `hpke_public`, and counts as a signature in the budget.
A JWS whose header carries the Ed25519 key that signs it:

```json
{"name": "jws-eddsa-jwk", "input": {"raw": {}},
 "steps": [
  {"do": "compute", "into": "header", "template": "{\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{{ b64urlraw(ed25519_public(key)) }}\"}}"},
  {"do": "compute", "into": "head", "template": "{{ b64urlraw(header) }}"},
  {"do": "return", "template": "{{ head + \".\" + b64urlraw($input) + \".\" + b64urlraw(ed25519_sign(key, head + \".\" + b64urlraw($input))) }}"}
 ]}
```

#### Compression and XML

DEFLATE (RFC 1951) and its two framings, and XML canonicalization, as the SAML bindings, XML
signatures and WS-Security use them:

- `deflate(value)`, `zlib_deflate(value)` (RFC 1950) and `gzip_deflate(value)` (RFC 1952)
  compress at level 6; the gzip header carries no name, MTIME 0 and OS 255, so the same input
  always gives the same bytes. Their input must not be tainted (rule 10).
- `inflate(value)`, `zlib_inflate(value)` and `gzip_inflate(value)` decompress, refusing a
  damaged stream, a wrong Adler-32 or CRC-32 or length, a zlib preset dictionary, a second
  gzip member and any byte after the end. One inflation writes at most 1 MiB (the size of a
  caller's input), and no more than the operation's byte budget has left: a stream that would
  inflate further is refused, never cut. The output counts against the budget like any other.
- `xml_c14n(algorithm, document[, inclusive_prefixes])` is the canonical form of a whole
  document. `algorithm` is the W3C identifier, fixed by the policy (rule 6):
  `http://www.w3.org/TR/2001/REC-xml-c14n-20010315` (Canonical XML 1.0),
  `http://www.w3.org/2006/12/xml-c14n11` (1.1, the same as 1.0 on a whole document) and
  `http://www.w3.org/2001/10/xml-exc-c14n#` (Exclusive XML Canonicalization 1.0), each also
  with `#WithComments` (exclusive: `WithComments` after the `#`). `inclusive_prefixes` is the
  `PrefixList` of an `InclusiveNamespaces` element (`#default` for the default namespace),
  exclusive only.
- `xml_escape(text)` writes text so it reads back the same as character data and as an
  attribute value: `& < > " '` as the predefined entities, TAB, LF and CR as character
  references. It refuses bytes that are not UTF-8 or not XML characters.

What a document may be: UTF-8, XML 1.0, at most 1 MiB, 64 levels of elements and 65,536
nodes, with no document type declaration. Without a DTD there is no entity but the five
predefined ones, so no external entity (XXE) and no expansion ("billion laughs") can occur;
a `<!DOCTYPE` is refused, and so is a reference to any other entity. Namespaces are checked
(an undeclared prefix, `xmlns:p=""` and a misused `xml` or `xmlns` are refused), and so are
the rules of well-formedness the parser (`quick-xml`) leaves to its caller: one root
element, no text outside it, legal characters, attributes unique by expanded name. Every
attribute is CDATA. A canonical form is at most 8 MiB and no more than the budget has left:
the exclusive form writes a declaration on every element that uses it, so 7 kB of input can
canonicalize to 1 MB. Each refusal is a `TemplateInvalid` error at rendering, before anything
is sent or returned. Selecting part of a document (an XPath, an element by ID) is not
offered: a policy that signs builds each signed element itself, so it canonicalizes exactly
that text, which under the exclusive form is the same as canonicalizing it in place.

A service provider's AuthnRequest in the HTTP-Redirect binding (SAML 2.0 Bindings section
3.4.4.1): DEFLATEd, base64- and URL-encoded, and signed over
`SAMLRequest=...&RelayState=...&SigAlg=...` as URL-encoded, which is how the node encodes a
query injection (`pct`). `key` is the service provider's RSA key, `sp_entity_id` and
`relay_state` are public fields:

```json
{"name": "saml-redirect",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "idp.example.com", "port": 443}]},
  {"do": "compute", "into": "request_id", "template": "_{{ $nonce }}"},
  {"do": "compute", "into": "authn", "template": "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{{ request_id }}\" Version=\"2.0\" IssueInstant=\"{{ time($unix, \"%Y-%m-%dT%H:%M:%SZ\") }}\" Destination=\"https://idp.example.com/sso\" AssertionConsumerServiceURL=\"https://sp.example.com/acs\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"><saml:Issuer>{{ xml_escape(sp_entity_id) }}</saml:Issuer><samlp:NameIDPolicy Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified\" AllowCreate=\"true\"/></samlp:AuthnRequest>"},
  {"do": "compute", "into": "saml_request", "template": "{{ b64(deflate(authn)) }}"},
  {"do": "compute", "into": "signed_query", "template": "SAMLRequest={{ pct(saml_request) }}&RelayState={{ pct(relay_state) }}&SigAlg={{ pct(\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\") }}"},
  {"do": "send", "request": {"from": "fixed", "method": "GET", "path": "/sso"},
   "inject": [
    {"target": {"kind": "query", "name": "SAMLRequest"}, "template": "{{ saml_request }}"},
    {"target": {"kind": "query", "name": "RelayState"}, "template": "{{ relay_state }}"},
    {"target": {"kind": "query", "name": "SigAlg"}, "template": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"},
    {"target": {"kind": "query", "name": "Signature"}, "template": "{{ b64(rsa_sign_pkcs1_sha256(pem(key), signed_query)) }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

The same with ECDSA P-256 (`ec_key` a raw scalar; the signature is `r || s`, as XML
Signature 1.1 section 6.4.3 encodes it):

```json
{"name": "saml-redirect-ecdsa",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "idp.example.com", "port": 443}]},
  {"do": "compute", "into": "request_id", "template": "_{{ $nonce }}"},
  {"do": "compute", "into": "authn", "template": "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{{ request_id }}\" Version=\"2.0\" IssueInstant=\"{{ time($unix, \"%Y-%m-%dT%H:%M:%SZ\") }}\" Destination=\"https://idp.example.com/sso\" AssertionConsumerServiceURL=\"https://sp.example.com/acs\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"><saml:Issuer>{{ xml_escape(sp_entity_id) }}</saml:Issuer><samlp:NameIDPolicy Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified\" AllowCreate=\"true\"/></samlp:AuthnRequest>"},
  {"do": "compute", "into": "saml_request", "template": "{{ b64(deflate(authn)) }}"},
  {"do": "compute", "into": "signed_query", "template": "SAMLRequest={{ pct(saml_request) }}&RelayState={{ pct(relay_state) }}&SigAlg={{ pct(\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\") }}"},
  {"do": "send", "request": {"from": "fixed", "method": "GET", "path": "/sso"},
   "inject": [
    {"target": {"kind": "query", "name": "SAMLRequest"}, "template": "{{ saml_request }}"},
    {"target": {"kind": "query", "name": "RelayState"}, "template": "{{ relay_state }}"},
    {"target": {"kind": "query", "name": "SigAlg"}, "template": "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"},
    {"target": {"kind": "query", "name": "Signature"}, "template": "{{ b64(p256_sign(ec_key, signed_query)) }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

The HTTP-POST binding carries the AuthnRequest with an enveloped signature (XML Signature
1.1, SAML 2.0 Core section 5), placed after the `Issuer`. The policy writes the request
around where the signature goes (`head`, `tail`); the reference covers the element its
`URI` names with the signature removed (the `enveloped-signature` transform), which is
`head + tail`, under the exclusive form. `SignedInfo` declares the `ds:` namespace itself,
so its canonical form alone is its canonical form in place:

```json
{"name": "saml-post",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "idp.example.com", "port": 443}]},
  {"do": "compute", "into": "request_id", "template": "_{{ $nonce }}"},
  {"do": "compute", "into": "head", "template": "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{{ request_id }}\" Version=\"2.0\" IssueInstant=\"{{ time($unix, \"%Y-%m-%dT%H:%M:%SZ\") }}\" Destination=\"https://idp.example.com/sso\" AssertionConsumerServiceURL=\"https://sp.example.com/acs\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"><saml:Issuer>{{ xml_escape(sp_entity_id) }}</saml:Issuer>"},
  {"do": "compute", "into": "tail", "template": "<samlp:NameIDPolicy Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified\" AllowCreate=\"true\"/></samlp:AuthnRequest>"},
  {"do": "compute", "into": "signed_info", "template": "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"#{{ request_id }}\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>{{ b64(sha256(xml_c14n(\"http://www.w3.org/2001/10/xml-exc-c14n#\", head + tail))) }}</ds:DigestValue></ds:Reference></ds:SignedInfo>"},
  {"do": "compute", "into": "signature", "template": "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{{ signed_info }}<ds:SignatureValue>{{ b64(rsa_sign_pkcs1_sha256(pem(key), xml_c14n(\"http://www.w3.org/2001/10/xml-exc-c14n#\", signed_info))) }}</ds:SignatureValue></ds:Signature>"},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/sso"},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/x-www-form-urlencoded"},
    {"target": {"kind": "body"}, "template": "SAMLRequest={{ pct(b64(head + signature + tail)) }}&RelayState={{ pct(relay_state) }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

A LogoutRequest is the same shape with its own elements. Reading and checking a SAML
Response is not covered: it would need an element selected by ID inside a document the
identity provider wrote, and checking a signature, neither of which is a function.

WS-Security over SOAP 1.1. A UsernameToken with a password digest, `base64(SHA-1(nonce +
created + password))` (UsernameToken Profile 1.1 section 3.1), needs no new function; the
digest is a hash of a secret, so it may go into a request but not back to the caller:

```json
{"name": "wss-username-token",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "ws.example.com", "port": 443}]},
  {"do": "compute", "into": "created", "template": "{{ time($unix, \"%Y-%m-%dT%H:%M:%SZ\") }}"},
  {"do": "compute", "into": "wss_nonce", "template": "{{ random(\"16\") }}"},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/service"},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "text/xml; charset=utf-8"},
    {"target": {"kind": "body"}, "template": "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Header><wsse:Security xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\" soap:mustUnderstand=\"1\"><wsse:UsernameToken><wsse:Username>{{ xml_escape(user) }}</wsse:Username><wsse:Password Type=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">{{ b64(sha1(wss_nonce + created + password)) }}</wsse:Password><wsse:Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\">{{ b64(wss_nonce) }}</wsse:Nonce><wsu:Created>{{ created }}</wsu:Created></wsse:UsernameToken></wsse:Security></soap:Header><soap:Body><m:Ping xmlns:m=\"urn:example:m\"/></soap:Body></soap:Envelope>"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

The caller's SOAP body signed with a timestamp (X.509 Token Profile 1.1: the certificate in a
BinarySecurityToken, a SecurityTokenReference to it). Each reference is the exclusive form of
an element the policy writes: the timestamp, and the `Body` element around the caller's
bytes. A body that is not one well-formed element there (one that closes the `Body` early
to add a second, or carries a DTD) fails the canonicalization, so nothing is signed or sent.
`certificate` is a public field (PEM):

```json
{"name": "wss-signed",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "ws.example.com", "port": 443}]},
  {"do": "compute", "into": "exc", "template": "http://www.w3.org/2001/10/xml-exc-c14n#"},
  {"do": "compute", "into": "timestamp", "template": "<wsu:Timestamp xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\" wsu:Id=\"ts\"><wsu:Created>{{ time($unix, \"%Y-%m-%dT%H:%M:%SZ\") }}</wsu:Created><wsu:Expires>{{ time(add($unix, \"300\"), \"%Y-%m-%dT%H:%M:%SZ\") }}</wsu:Expires></wsu:Timestamp>"},
  {"do": "compute", "into": "body_open", "template": "<soap:Body xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\" wsu:Id=\"body\">"},
  {"do": "compute", "into": "signed_info_head", "template": "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"#ts\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>{{ b64(sha256(xml_c14n(exc, timestamp))) }}</ds:DigestValue></ds:Reference><ds:Reference URI=\"#body\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>"},
  {"do": "compute", "into": "security_head", "template": "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Header><wsse:Security xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\" soap:mustUnderstand=\"1\"><wsse:BinarySecurityToken EncodingType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary\" ValueType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3\" wsu:Id=\"cert\">{{ b64(pem(certificate)) }}</wsse:BinarySecurityToken>{{ timestamp }}<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"},
  {"do": "compute", "into": "key_info", "template": "<ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI=\"#cert\" ValueType=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3\"/></wsse:SecurityTokenReference></ds:KeyInfo></ds:Signature></wsse:Security></soap:Header>"},
  {"do": "send", "request": {"from": "caller", "methods": ["POST"], "paths": ["/service"]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "text/xml; charset=utf-8"},
    {"target": {"kind": "body"}, "template": "{{ security_head + signed_info_head + b64(sha256(xml_c14n(exc, body_open + $body + \"</soap:Body>\"))) + \"</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>\" + b64(rsa_sign_pkcs1_sha256(pem(key), xml_c14n(exc, signed_info_head + b64(sha256(xml_c14n(exc, body_open + $body + \"</soap:Body>\"))) + \"</ds:DigestValue></ds:Reference></ds:SignedInfo>\"))) + \"</ds:SignatureValue>\" + key_info + body_open + $body + \"</soap:Body></soap:Envelope>\" }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

#### SRP-6a and OpenPGP

SRP-6a (RFC 2945, RFC 5054), the client's side, in the groups of RFC 5054 appendix A
(`rfc5054_1024`, `rfc5054_1536`, `rfc5054_2048`, `rfc5054_3072`, `rfc5054_4096`,
`rfc5054_6144`, `rfc5054_8192`; the last four are the RFC 3526 primes) with `sha1`, `sha256`,
`sha384` or `sha512`. The group and the hash are fixed by the policy (rule 6). Each step is a
function, so a service's variant is a different template, not new code:

- `srp_public(group, private)` is `g^private mod N` padded to the length of `N`: `A` from a
  private value `a` (`random("32")` in a `compute` step, kept for the second request), or the
  verifier `v` from `x`. One-way, like `hpke_public`.
- `srp_x(hash, salt, identity, password)` is `H(salt | H(identity | ":" | password))`
  (RFC 5054 section 2.4). A service that hashes differently writes the identity it hashes
  (a prefix before the user name, or nothing) or hashes the password first (`pbkdf2`). A
  key derived from the password: rule 8.
- `srp_u(group, hash, A, B)` is `H(PAD(A) | PAD(B))`.
- `srp_premaster(group, hash, x, private, B)` is `S = (B - k * g^x)^(private + u * x) mod N`
  with `k = H(N | PAD(g))` and `u` as above, padded to the length of `N`. It refuses a `B`
  of zero or not below `N` and a `u` of zero (RFC 5054 section 2.6). Always a secret, never
  controlled, like `ecdh`, so `sha256(S)` (the session key `K` most services use) stays a
  secret too.
- `srp_m1(group, hash, identity, salt, A, B, K)` is the client's proof `H(H(N) xor H(g) |
  H(identity) | salt | A | B | K)` (RFC 2945 section 3), `N` and `g` without leading zeros,
  `A` and `B` as the policy passes them. A hash: untainted when a captured or chosen value
  is in it, as the salt and `B` are.
- `srp_verify(hash, A, M1, K, M2)` is empty when the server's proof `M2` is
  `H(A | M1 | K)`, compared in constant time, and fails the operation otherwise, so nothing
  after it runs and nothing is returned to a server that does not know the verifier.

Every value that depends on a secret is computed on `crypto-bigint`'s constant-time big
integers (Montgomery multiplication, a fixed-window exponentiation over every bit of the
exponent's precision with constant-time table selection), at precisions fixed by the group and
by the lengths of the inputs. Public values (`B`, `A`, `u`, `k`) are checked in variable time.
Timing on real hardware is not measured. A premaster secret counts as 3 signatures against
the budget of 32 (three exponentiations), `srp_public` as one.

A login in two requests: the node sends the user and `A`, reads the salt and `B`, sends
`M1`, and checks `M2` before it returns anything (`user` a public field, `password` a secret
or guessable field):

```json
{"name": "srp-login",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "auth.example.com", "port": 443}]},
  {"do": "compute", "into": "srp_private", "template": "{{ random(\"32\") }}"},
  {"do": "compute", "into": "srp_a", "template": "{{ srp_public(\"rfc5054_2048\", srp_private) }}"},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/srp/init"},
   "inject": [{"target": {"kind": "body"}, "template": "{\"user\":\"{{ json(user) }}\",\"A\":\"{{ hex(srp_a) }}\"}"}]},
  {"do": "receive", "capture": [
    {"source": {"from": "json", "pointer": "/salt"}, "into": {"kind": "temp", "name": "salt", "secret": false}},
    {"source": {"from": "json", "pointer": "/B"}, "into": {"kind": "temp", "name": "srp_b", "secret": false}}]},
  {"do": "compute", "into": "srp_secret_x", "template": "{{ srp_x(\"sha256\", hexdecode(salt), user, password) }}"},
  {"do": "compute", "into": "srp_key", "template": "{{ sha256(srp_premaster(\"rfc5054_2048\", \"sha256\", srp_secret_x, srp_private, hexdecode(srp_b))) }}"},
  {"do": "compute", "into": "srp_m1", "template": "{{ srp_m1(\"rfc5054_2048\", \"sha256\", user, hexdecode(salt), srp_a, hexdecode(srp_b), srp_key) }}"},
  {"do": "send", "request": {"from": "fixed", "method": "POST", "path": "/srp/verify"},
   "inject": [{"target": {"kind": "body"}, "template": "{\"user\":\"{{ json(user) }}\",\"M1\":\"{{ hex(srp_m1) }}\"}"}]},
  {"do": "receive", "capture": [
    {"source": {"from": "json", "pointer": "/M2"}, "into": {"kind": "temp", "name": "srp_m2", "secret": false}}]},
  {"do": "compute", "into": "server_proved", "template": "{{ srp_verify(\"sha256\", srp_a, srp_m1, srp_key, hexdecode(srp_m2)) }}"},
  {"do": "return", "response": {"body": {"json": ["/session"]}}}
 ]}
```

What the analysis holds the SRP functions to, beyond the rules below (rule 11): the private
value of `srp_public` and `srp_premaster` is neither caller-chosen nor captured (a `random` or
a field: someone who picked it would know `A`'s discrete logarithm and the premaster secret);
`B` and every argument of `srp_verify` come from the policy or the destination, never from
the caller; a mixed value may not reach `srp_u`, `srp_premaster` or `srp_verify`, which fail
on some inputs (rule 1).

OpenPGP (RFC 9580; version 4 signatures are those of RFC 4880 too): the framing is four
functions, and a signature is the template's, over the signature functions the engine already
has, so a version, an algorithm or a subpacket is a different template:

- `pgp_packet(type, body)`: a packet in the OpenPGP format (section 4.2.1), the header
  `0xC0 | type` (1 to 63) and the shortest body length (one, two or five octets).
- `pgp_subpacket(type, body)`: a signature subpacket (section 5.2.3.7), its length, the type
  octet 1 to 255 (bit 7 is the critical flag: `130` is a critical type 2) and the body.
- `pgp_mpi(value)`: a multiprecision integer (section 3.2), the bit count in two octets and
  the value without leading zeros, at most 65,535 bits. Its length depends on the value, so
  its input must not be tainted (rule 10); the public key and the signature never are.
- `pgp_armor(label, data[, "crc24"])`: ASCII armor (section 6.2) with the label `SIGNATURE`,
  `MESSAGE`, `PUBLIC KEY BLOCK` or `PRIVATE KEY BLOCK` (fixed by the policy, rule 6), no
  armor header, base64 lines of 64 characters and LF line ends. The CRC-24 line comes only
  with `"crc24"`: RFC 9580 section 6.1 says not to emit it, RFC 4880 readers expect it.

A detached version 4 signature of the caller's bytes (type 0x00, binary), RSA (algorithm 1),
SHA-256: the hashed data is the payload, the signature's hashed part (version, type,
algorithms, the hashed subpackets with their length) and the trailer `0x04 0xFF` with the
length of the hashed part. The key's fingerprint is the SHA-1 of `0x99`, a two-octet length
and the public key packet's body, which the template rebuilds from the key and its creation
time (`rsa_key` a PKCS#8 PEM, `key_created` a public field in Unix seconds):

```json
{"name": "openpgp-rsa", "input": {"raw": {"max_len": 65536}},
 "steps": [
  {"do": "compute", "into": "key_body", "template": "{{ hexdecode(\"04\") + be32(key_created) + hexdecode(\"01\") + pgp_mpi(rsa_public(\"n\", pem(rsa_key))) + pgp_mpi(rsa_public(\"e\", pem(rsa_key))) }}"},
  {"do": "compute", "into": "fingerprint", "template": "{{ sha1(hexdecode(\"99\") + be16(len(key_body)) + key_body) }}"},
  {"do": "compute", "into": "hashed_subpackets", "template": "{{ pgp_subpacket(\"2\", be32($unix)) + pgp_subpacket(\"33\", hexdecode(\"04\") + fingerprint) }}"},
  {"do": "compute", "into": "hashed_part", "template": "{{ hexdecode(\"04000108\") + be16(len(hashed_subpackets)) + hashed_subpackets }}"},
  {"do": "compute", "into": "signed", "template": "{{ $input + hashed_part + hexdecode(\"04ff\") + be32(len(hashed_part)) }}"},
  {"do": "compute", "into": "unhashed", "template": "{{ pgp_subpacket(\"16\", slice(fingerprint, \"12\", \"8\")) }}"},
  {"do": "return", "template": "{{ pgp_armor(\"SIGNATURE\", pgp_packet(\"2\", hashed_part + be16(len(unhashed)) + unhashed + slice(sha256(signed), \"0\", \"2\") + pgp_mpi(rsa_sign_pkcs1(\"sha256\", pem(rsa_key), signed))), \"crc24\") }}"}
 ]}
```

The same with Ed25519 as GnuPG writes it (EdDSALegacy, algorithm 22, RFC 9580 section
5.5.5.5: the curve OID, the public key as an MPI after `0x40`, and `r` and `s` as two MPIs).
The EdDSA signature is over the digest (section 5.2.3.4), not the data (`ed_key` the 32-byte
secret):

```json
{"name": "openpgp-eddsa-legacy", "input": {"raw": {"max_len": 65536}},
 "steps": [
  {"do": "compute", "into": "key_body", "template": "{{ hexdecode(\"04\") + be32(key_created) + hexdecode(\"16092b06010401da470f01\") + pgp_mpi(hexdecode(\"40\") + ed25519_public(ed_key)) }}"},
  {"do": "compute", "into": "fingerprint", "template": "{{ sha1(hexdecode(\"99\") + be16(len(key_body)) + key_body) }}"},
  {"do": "compute", "into": "hashed_subpackets", "template": "{{ pgp_subpacket(\"2\", be32($unix)) + pgp_subpacket(\"33\", hexdecode(\"04\") + fingerprint) }}"},
  {"do": "compute", "into": "hashed_part", "template": "{{ hexdecode(\"04001608\") + be16(len(hashed_subpackets)) + hashed_subpackets }}"},
  {"do": "compute", "into": "digest", "template": "{{ sha256($input + hashed_part + hexdecode(\"04ff\") + be32(len(hashed_part))) }}"},
  {"do": "compute", "into": "signature", "template": "{{ ed25519_sign(ed_key, digest) }}"},
  {"do": "compute", "into": "unhashed", "template": "{{ pgp_subpacket(\"16\", slice(fingerprint, \"12\", \"8\")) }}"},
  {"do": "return", "template": "{{ pgp_armor(\"SIGNATURE\", pgp_packet(\"2\", hashed_part + be16(len(unhashed)) + unhashed + slice(digest, \"0\", \"2\") + pgp_mpi(slice(signature, \"0\", \"32\")) + pgp_mpi(slice(signature, \"32\", \"32\"))), \"crc24\") }}"}
 ]}
```

A version 6 signature (RFC 9580 section 5.2.3) with Ed25519 (algorithm 27): a v6 key packet
(the key material's length in four octets), a v6 fingerprint (SHA-256 of `0x9B`, a four-octet
length and the key packet's body), four-octet subpacket lengths, a fresh 16-octet salt hashed
before the data, the trailer `0x06 0xFF`, and the 64-octet native signature; no issuer key ID
subpacket, and armor without the CRC-24:

```json
{"name": "openpgp-v6-ed25519", "input": {"raw": {"max_len": 65536}},
 "steps": [
  {"do": "compute", "into": "key_body", "template": "{{ hexdecode(\"06\") + be32(key_created) + hexdecode(\"1b00000020\") + ed25519_public(ed_key) }}"},
  {"do": "compute", "into": "fingerprint", "template": "{{ sha256(hexdecode(\"9b\") + be32(len(key_body)) + key_body) }}"},
  {"do": "compute", "into": "salt", "template": "{{ random(\"16\") }}"},
  {"do": "compute", "into": "hashed_subpackets", "template": "{{ pgp_subpacket(\"2\", be32($unix)) + pgp_subpacket(\"33\", hexdecode(\"06\") + fingerprint) }}"},
  {"do": "compute", "into": "hashed_part", "template": "{{ hexdecode(\"06001b08\") + be32(len(hashed_subpackets)) + hashed_subpackets }}"},
  {"do": "compute", "into": "digest", "template": "{{ sha256(salt + $input + hashed_part + hexdecode(\"06ff\") + be32(len(hashed_part))) }}"},
  {"do": "return", "template": "{{ pgp_armor(\"SIGNATURE\", pgp_packet(\"2\", hashed_part + be32(\"0\") + slice(digest, \"0\", \"2\") + u8(\"16\") + salt + ed25519_sign(ed_key, digest))) }}"}
 ]}
```

Not covered: text signatures (type 0x01, which hash the data with its line ends made CR LF),
cleartext signatures (dash escaping), one-pass signed and encrypted messages (session keys,
AES-OCB and CFB are not functions), and key generation (certificates are made by the owner).
#### Parameter lists, derived EC keys and binary messages

Three families for the schemes of `docs/design.md` section 11 that needed them, each
checked against the published vectors in `crates/engine/tests/schemes_primitives.rs`:

- `sorted_params(list, ...)` is the parameter normalization of RFC 5849 section 3.4.1.3.2
  (OAuth 1.0a), which other query-string signatures share. Each of its 1 to 8 arguments is a
  list in the `application/x-www-form-urlencoded` form (`&` between pairs, the first `=`
  between name and value, `+` a space, `%XX` a byte); every pair of every list is decoded,
  percent-encoded again as RFC 3986 says (all but `A-Z a-z 0-9 - . _ ~` as `%XX`, in
  uppercase), sorted by name and then value in byte order, and joined as `name=value` with `&`.
  A pair without `=` has an empty value, empty pairs are dropped, and a `%` not followed by
  two hex digits fails. `canonical_query` keeps a `+` as itself, as SigV4 does; this one reads
  it as a space, as form decoding does.
- `utf16le(text)` and `utf16be(text)` write UTF-8 text as UTF-16 code units (RFC 2781),
  without a byte order mark; text that is not UTF-8 fails. `uint_be(value)` and
  `uint_le(value)` read 1 to 8 bytes as an unsigned integer, in decimal: the inverse of
  `be16` ... `le64`, for the length and offset fields of a binary message a server sends.
- `kbkdf_ec_key(curve, hash, key, fixed_prefix, fixed_suffix)` derives an elliptic-curve
  private key from a KDF: candidate `i` (one byte, 1 to 254) is `kbkdf_counter(hash, key,
  fixed_prefix + i + fixed_suffix, n)` for the length `n` of the curve's order, and the first
  candidate `c` with `c <= n - 2` gives the key `c + 1` (FIPS 186-5 appendix A.2.2, rejection
  sampling; the comparison is constant time). The curve is `p256`, `p384` or `k256` and the
  hash `sha256`, `sha384` or `sha512` (rule 6). The key is a secret like any derived key
  (rule 8): it may sign, and `ecdsa_public` of it may be handed back; it never may itself.
  Feedback and double-pipeline modes of SP 800-108 are not offered (no published vector was
  at hand to check them).

`md4` is MD4 (RFC 1320), broken; it is kept for NTLM and flagged `weak_mechanism` in the
summary of every operation that calls it.

OAuth 1.0a with HMAC-SHA1 (RFC 5849 section 3.4.2) over the caller's query and form body.
The base string is the method, the base string URI (`$scheme`, `$authority` without the
default port, `$pathname`) and the normalized parameters of the query, the body and the
protocol parameters, each part encoded once more; the key is the two secrets, encoded, joined
by `&`. The token is public in OAuth 1.0a (it travels in every request); its secret is not:

```json
{"name": "oauth1-hmac-sha1",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "send", "request": {"from": "caller", "methods": ["GET", "POST"], "paths": ["/1.1/**"], "query": [{"name": "count", "pattern": "[0-9]{1,3}"}, {"name": "q", "pattern": "[a-z ]{1,64}"}]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/x-www-form-urlencoded"},
    {"target": {"kind": "header", "name": "Authorization"}, "template": "OAuth oauth_consumer_key=\"{{ pct(consumer_key) }}\", oauth_nonce=\"{{ $nonce }}\", oauth_signature=\"{{ pct(b64(hmac_sha1(pct(consumer_secret) + \"&\" + pct(token_secret), $method + \"&\" + pct($scheme + \"://\" + $authority + $pathname) + \"&\" + pct(sorted_params($query, $body, \"oauth_consumer_key=\" + pct(consumer_key) + \"&oauth_nonce=\" + $nonce + \"&oauth_signature_method=HMAC-SHA1&oauth_timestamp=\" + $unix + \"&oauth_token=\" + pct(token) + \"&oauth_version=1.0\"))))) }}\", oauth_signature_method=\"HMAC-SHA1\", oauth_timestamp=\"{{ $unix }}\", oauth_token=\"{{ pct(token) }}\", oauth_version=\"1.0\""}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

The body counts only when it is a form (RFC 5849 section 3.4.1.3.1), so this policy sets
the content type itself; for a JSON body, leave `$body` out of `sorted_params` and the
`Content-Type` injection out. RSA-SHA1 (section 3.4.3) signs the same base string with the
consumer's RSA key (`key`, PEM):

```json
{"name": "oauth1-rsa-sha1",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "api.example.com", "port": 443}]},
  {"do": "send", "request": {"from": "caller", "methods": ["GET", "POST"], "paths": ["/1.1/**"], "query": [{"name": "count", "pattern": "[0-9]{1,3}"}, {"name": "q", "pattern": "[a-z ]{1,64}"}]},
   "inject": [
    {"target": {"kind": "header", "name": "Content-Type"}, "template": "application/x-www-form-urlencoded"},
    {"target": {"kind": "header", "name": "Authorization"}, "template": "OAuth oauth_consumer_key=\"{{ pct(consumer_key) }}\", oauth_nonce=\"{{ $nonce }}\", oauth_signature=\"{{ pct(b64(rsa_sign_pkcs1(\"sha1\", pem(key), $method + \"&\" + pct($scheme + \"://\" + $authority + $pathname) + \"&\" + pct(sorted_params($query, $body, \"oauth_consumer_key=\" + pct(consumer_key) + \"&oauth_nonce=\" + $nonce + \"&oauth_signature_method=RSA-SHA1&oauth_timestamp=\" + $unix + \"&oauth_token=\" + pct(token) + \"&oauth_version=1.0\"))))) }}\", oauth_signature_method=\"RSA-SHA1\", oauth_timestamp=\"{{ $unix }}\", oauth_token=\"{{ pct(token) }}\", oauth_version=\"1.0\""}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

PLAINTEXT (section 3.4.4) is the key itself, `oauth_signature="{{ pct(pct(consumer_secret) +
"&" + pct(token_secret)) }}"`, which TLS alone protects.

AWS Signature Version 4A signs with an ECDSA P-256 key derived from the secret access key:
the KDF key is `"AWS4A"` and the secret, the fixed input the label
`AWS4-ECDSA-P256-SHA256`, a zero byte, the access key ID and the candidate byte, then the
length 256 in bits. The string to sign and the canonical request are those of SigV4 with the
credential scope `date/service/aws4_request` and the region set in a signed header:

```json
{"name": "sigv4a",
 "steps": [
  {"do": "open", "connection": "https", "destinations": [{"host": "s3.example.com", "port": 443}]},
  {"do": "compute", "into": "signing_key", "template": "{{ kbkdf_ec_key(\"p256\", \"sha256\", \"AWS4A\" + secret_access_key, \"AWS4-ECDSA-P256-SHA256\\0\" + access_key_id, be32(\"256\")) }}"},
  {"do": "compute", "into": "amz_date", "template": "{{ time($unix, \"%Y%m%dT%H%M%SZ\") }}"},
  {"do": "compute", "into": "scope", "template": "{{ time($unix, \"%Y%m%d\") }}/s3/aws4_request"},
  {"do": "send", "request": {"from": "caller", "methods": ["GET", "PUT"], "paths": ["/bucket/**"], "query": [{"name": "versionId", "pattern": "[0-9]{1,8}"}, {"name": "list-type", "pattern": "2"}]},
   "inject": [
    {"target": {"kind": "header", "name": "X-Amz-Date"}, "template": "{{ amz_date }}"},
    {"target": {"kind": "header", "name": "X-Amz-Region-Set"}, "template": "*"},
    {"target": {"kind": "header", "name": "X-Amz-Content-Sha256"}, "template": "{{ hex(sha256($body)) }}"},
    {"target": {"kind": "header", "name": "Authorization"}, "template": "AWS4-ECDSA-P256-SHA256 Credential={{ access_key_id }}/{{ scope }}, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-region-set, Signature={{ hex(p256_sign_der(signing_key, \"AWS4-ECDSA-P256-SHA256\\n\" + amz_date + \"\\n\" + scope + \"\\n\" + hex(sha256($method + \"\\n\" + $pathname + \"\\n\" + canonical_query($query) + \"\\nhost:\" + $host + \"\\nx-amz-content-sha256:\" + hex(sha256($body)) + \"\\nx-amz-date:\" + amz_date + \"\\nx-amz-region-set:*\\n\\nhost;x-amz-content-sha256;x-amz-date;x-amz-region-set\\n\" + hex(sha256($body)))))) }}"}]},
  {"do": "return", "response": {"body": "all"}}
 ]}
```

NTLMv2 (MS-NLMP) over HTTP is bound to its connection: the server answers NEGOTIATE with a
CHALLENGE and accepts AUTHENTICATE only on the same connection. An HTTPS `send` opens its own
connection, so the policy writes HTTP/1.1 itself over one `tls` connection, then relays the
caller's requests on the authenticated connection. AUTHENTICATE carries NTLMv2 with the
server's timestamp (MS-NLMP section 3.1.5.1.2), `MsvAvFlags` announcing a MIC, and the MIC
over the three messages; `user` and `domain` are public fields, `password` a guessable one:

```json
{"name": "ntlm-http",
 "steps": [
  {"do": "open", "connection": "tls", "destinations": [{"host": "intranet.example.com", "port": 443}]},
  {"do": "compute", "into": "negotiate", "template": "{{ hexdecode(\"4e544c4d5353500001000000058208a2000000002800000000000000280000000a00614a0000000f\") }}"},
  {"do": "send", "template": "GET /api/ HTTP/1.1\r\nHost: {{ $host }}\r\nAuthorization: NTLM {{ b64(negotiate) }}\r\n\r\n"},
  {"do": "receive", "until": ["\r\n\r\n"], "capture": [{"source": {"from": "regex", "pattern": "\r\nWWW-Authenticate: NTLM ([A-Za-z0-9+/=]+)\r\n"}, "into": {"kind": "temp", "name": "challenge", "secret": false}}]},
  {"do": "compute", "into": "type2", "template": "{{ b64decode(challenge) }}"},
  {"do": "compute", "into": "target_info", "template": "{{ slice(type2, uint_le(slice(type2, \"44\", \"4\")), uint_le(slice(type2, \"40\", \"2\"))) }}"},
  {"do": "compute", "into": "client_challenge", "template": "{{ random(\"8\") }}"},
  {"do": "compute", "into": "blob", "template": "{{ hexdecode(\"0101000000000000\") + slice(between(target_info, hexdecode(\"07000800\"), \"\"), \"0\", \"8\") + client_challenge + hexdecode(\"00000000\") + slice(target_info, \"0\", add(len(target_info), \"-4\")) + hexdecode(\"0600040002000000\") + hexdecode(\"0000000000000000\") }}"},
  {"do": "compute", "into": "nt_owf", "template": "{{ hmac_md5(md4(utf16le(password)), utf16le(upper(user) + domain)) }}"},
  {"do": "compute", "into": "nt_proof", "template": "{{ hmac_md5(nt_owf, slice(type2, \"24\", \"8\") + blob) }}"},
  {"do": "compute", "into": "nt_response", "template": "{{ nt_proof + blob }}"},
  {"do": "compute", "into": "session_key", "template": "{{ hmac_md5(nt_owf, nt_proof) }}"},
  {"do": "compute", "into": "o_user", "template": "{{ add(\"88\", len(utf16le(domain))) }}"},
  {"do": "compute", "into": "o_host", "template": "{{ add(o_user, len(utf16le(user))) }}"},
  {"do": "compute", "into": "o_lm", "template": "{{ add(o_host, len(utf16le(\"NODE\"))) }}"},
  {"do": "compute", "into": "o_nt", "template": "{{ add(o_lm, \"24\") }}"},
  {"do": "compute", "into": "head", "template": "{{ \"NTLMSSP\\0\" + le32(\"3\") + le16(\"24\") + le16(\"24\") + le32(o_lm) + le16(len(nt_response)) + le16(len(nt_response)) + le32(o_nt) + le16(len(utf16le(domain))) + le16(len(utf16le(domain))) + le32(\"88\") + le16(len(utf16le(user))) + le16(len(utf16le(user))) + le32(o_user) + le16(len(utf16le(\"NODE\"))) + le16(len(utf16le(\"NODE\"))) + le32(o_host) + le16(\"0\") + le16(\"0\") + le32(add(o_nt, len(nt_response))) + slice(type2, \"20\", \"4\") + hexdecode(\"0a00614a0000000f\") }}"},
  {"do": "compute", "into": "payload", "template": "{{ utf16le(domain) + utf16le(user) + utf16le(\"NODE\") + hexdecode(\"000000000000000000000000000000000000000000000000\") + nt_response }}"},
  {"do": "compute", "into": "mic", "template": "{{ hmac_md5(session_key, negotiate + type2 + head + hexdecode(\"00000000000000000000000000000000\") + payload) }}"},
  {"do": "send", "template": "GET /api/ HTTP/1.1\r\nHost: {{ $host }}\r\nAuthorization: NTLM {{ b64(head + mic + payload) }}\r\n\r\n"},
  {"do": "receive", "until": ["\r\n\r\n"]},
  {"do": "return", "relay": {"sends": ["GET /api/[a-z0-9/]{0,64} HTTP/1\\.1\r\nHost: intranet\\.example\\.com\r\n\r\n"]}}
 ]}
```

What the node reads is cut at the end of each header block (`until`), so a server that sends
a body with its 401 leaves that body for the next read; the relay hands the caller each read
as it comes. The user name is upper-cased in ASCII only (`upper`), so a name outside ASCII
needs the owner to store it upper-cased. A Kerberos `Negotiate` token
(SPNEGO) is not built here either.

### The analysis

Every template is analysed before the policy is signed. Each expression has four properties:

| Property | Set by | Kept through | Removed by |
| --- | --- | --- | --- |
| *tainted*: holds a secret in reversible form | secret fields (guessable or not), secret temps, every `ecdh`, `tls_exporter`, `hpke_open`, `hpke_export` and `hpke_receiver_export` result; a key derived from a tainted value (`hkdf`, `hkdf_expand`, `concat_kdf`, `kbkdf_counter`, `kbkdf_ec_key`, `kerberos_dk`, `hpke_derive_key`: rule 8); a plain hash (`md4` `md5` `sha1` `sha256` `sha384` `sha512` `sha512_256` `keccak256` `sha3_*` `shake128` `shake256` `turboshake*` `kt*`) of a tainted value with no controlled bytes in it | every function not listed as removing it, and `+`: the encodings, `slice`, `between`, `add`, the fixed-width encoders, `json_set_number`, `nfold`, the `cbor_*` functions, and encryption to a public key (`rsa_encrypt_*`, and `hpke_seal` when the info, AAD or plaintext is tainted, or a PSK or sender key that is not a *secret key*: whoever holds the private key reads it) | a plain hash of a value that is also controlled; `hmac_*`, `pbkdf2`, `pbkdf2_sha256`, `totp`, `hpke_public`, the signatures and `len`; `aes_cmac` and `aes_cbc_mac` under a secret key; symmetric encryption and key wrapping, only as rule 4 says |
| *controlled*: chosen by the caller or the server | `$method` `$path` `$pathname` `$query` `$body` `$input`, captured values (temps) | everything except `ecdh`, `tls_exporter`, `hpke_export` and `hpke_receiver_export`, whose result depends on a key nobody chooses, and a key derived from a tainted value, of which the caller chooses no byte | — |
| *caller-chosen*: chosen by the caller (not only a server) | `$method` `$path` `$pathname` `$query` `$body` `$input` | everything except `ecdh`, `tls_exporter`, `hpke_export`, `hpke_receiver_export` and a key derived from a tainted value | — |
| *secret key*: a strong secret nobody else knows, usable as a key | a secret field that is not guessable | `b64decode` `b32decode` `hexdecode` `pem` `trim` `slice` of it | everything else, including hashes, MACs and `+`: a hash or MAC of a key is a new value some operation may hand back |
| *guessable*: a guess can be checked against it | guessable fields | every function except `len`, and `+` | `len` |

A request variable of an injection that holds what another injection of the same `send` put
there has the properties of the caller's part followed by those of each injected template, as
`+` joins them; an injected header or query parameter read by name, and an injected body read
as `$body`, is exactly its template ([Injection order](#injection-order)).

An argument is *mixed* when it is both tainted and controlled (a secret and chosen bytes in one
value).

Rules:

1. A mixed value may not reach a sensitive argument, where failing or not, or the result,
   would tell the caller something about the secret:

   | Function | Sensitive arguments |
   | --- | --- |
   | `b64decode` `b32decode` `hexdecode` `pctdecode` `pem` `canonical_query` `u8` `be16` `be32` `be64` `le16` `le32` `le64` `random` | the input |
   | `time(unix, format)` | both |
   | `totp(seed, digits, period)` | `digits` and `period` |
   | `pbkdf2_sha256(password, salt, rounds, length)` `pbkdf2(hash, password, salt, rounds, length)` | `rounds` and `length` |
   | `aes_gcm_encrypt(key, nonce12, ...)` `aes_cbc_encrypt(key, iv16, ...)` `chacha20_poly1305_encrypt(key32, nonce12, ...)` `aes_cbc_hmac_encrypt(key, iv16, ...)` `aes_eax_encrypt(key, nonce16, ...)` `aes_cts_encrypt(key, iv16, ...)` | the key and the nonce or IV |
   | `aes_ccm_encrypt(key, nonce, tag_length, ...)` | the key, the nonce and the tag length |
   | `aes_kw_wrap(kek, key)` `aes_kwp_wrap(kek, key)` `aes_cmac(key, msg)` `aes_cbc_mac(key, msg)` `kerberos_dk(key, constant)` | the key (the KEK) |
   | `hkdf`, `hkdf_expand`, `concat_kdf`, `kbkdf_counter`, `shake128`, `shake256`, `nfold`, `kt128`, `kt256`, `tls_exporter`, `hpke_export`, `hpke_receiver_export` | the length |
   | `turboshake128` `turboshake256` | the domain byte and the length |
   | `hpke_seal` `hpke_export` | the recipient's public key, the PSK, its id and the sender's key |
   | `hpke_open` `hpke_receiver_export` | every argument after the mode: whether the call fails tells whether they match what the sender used |
   | `hpke_public` `hpke_derive_key` | the key or `ikm` |
   | `mldsa_sign` `mldsa_public` `sm2_sign` | the key |
   | the signatures | the key |
   | `rsa_encrypt_oaep(hash, public_key, msg)` `rsa_encrypt_pkcs1(public_key, msg)` | the public key |
   | `ecdh(curve, peer_public, private)` | the peer key and the private key |
   | `cbor_int` `cbor_text` | the input |
   | `cbor_array` `cbor_map` `cbor_tag` | every argument (each is checked to be one item) |
   | `ed25519_public` `ed448_public` | the key |
   | `ecdsa_public(curve, key)` `rsa_public(form, key)` | the key |
   | `inflate` `zlib_inflate` `gzip_inflate` `xml_escape` | the input: whether it fails tells whether the secret is a well-formed stream or text |
   | `utf16le` `utf16be` `uint_be` `uint_le` | the input: whether it fails tells whether the secret is UTF-8, or 1 to 8 bytes |
   | `sorted_params` | every list: whether it fails tells whether the secret is a well-formed list |

   A tainted value in one sensitive argument of `time`, `totp`, `pbkdf2_sha256` or `pbkdf2` and
   a controlled value in another are refused too: `time(secret, $input)` lets the caller pick
   which digits of the secret come out.
2. A tainted and a controlled value may not meet anywhere in `replace`, `xor`, `slice`,
   `between`, `add`, `json_set_number`, `xml_c14n` or `sorted_params`: `slice(key, $input, "1")` would hand the secret out
   a byte at a time, `between(key, $input, "")` would tell where a chosen text sits in it, and
   `add` would fail or not with its size. A captured secret temp is both tainted and
   controlled, so these functions cut only public temps and secret fields (with fixed
   numbers and delimiters). In `json_set(object, key, value)`, a tainted object or key may not
   meet a controlled value in any argument (the value itself is only escaped and appended).
   In `cbor_map`, a tainted key may not meet a controlled key: the order of the pairs, and
   whether two keys are equal, compare them.
   `xml_c14n` sorts attributes and namespace declarations by comparing them, drops what is
   not used, and fails on a malformed document: a secret next to chosen markup would be
   compared, cut or tested by it. `sorted_params` sorts the pairs of all its lists together:
   the order a secret pair comes out in tells how it compares with chosen pairs.
3. A hash of secret bytes alone is as good as the secret wherever the secret is hashed
   before use (an HMAC key longer than its block, an Ed25519 seed), so it stays tainted:
   `hex(sha256(key))` is refused as a derivation output, `hex(sha256(key + $input))` is not.
4. Encryption under a secret key hides only the key: the output is tainted when the nonce, the
   message or the AAD is tainted. A secret in the message stays readable, because another
   operation may encrypt chosen bytes under the same key and a chosen nonce and so give back
   the keystream. Under a key that is not a secret key, the output is tainted when any
   argument is. The same holds for `aes_cbc_hmac_encrypt`, `aes_ccm_encrypt`,
   `aes_eax_encrypt`, `aes_cts_encrypt`, and for `aes_kw_wrap` and `aes_kwp_wrap` (the wrapped
   key is the message: a fresh `random(16)` wrapped under a secret KEK is not tainted, a secret
   field wrapped under any KEK is). `aes_cmac` and `aes_cbc_mac` are one-way under a secret
   key; under any other key they keep the taint, since a one-block CBC-MAC is the block
   encrypted and whoever knows the key decrypts it.
5. The output of an operation with no connection (a derivation) may not be tainted or
   guessable. Since only `len` removes
   *guessable*, a derivation may depend on a guessable field only through `len`.
6. An argument that names a hash or a curve (`pbkdf2`, `rsa_sign_pkcs1`, `rsa_sign_pss`,
   `rsa_encrypt_oaep`, `ecdh`, `ecdh_public`, `hkdf`, `hkdf_expand`, `concat_kdf`,
   `kbkdf_counter`, `kbkdf_ec_key` (its curve and hash), `ecdsa_sign_prehash`, `dsa_sign`, `dsa_sign_der`, the suite and mode of
   the `hpke_*` functions, the KEM of `hpke_public` and `hpke_derive_key`, the domain byte of
   `turboshake*`, the parameter set of `mldsa_sign` and `mldsa_public`) must be neither tainted nor controlled: the policy fixes the algorithm, so no caller can downgrade it.
   So must the curve of `ecdsa_public`, the form of `rsa_public`, the algorithm of
   `xml_c14n`, the group and hash of the `srp_*` functions and the label and checksum of
   `pgp_armor`.
7. The public key of `rsa_encrypt_oaep`, `rsa_encrypt_pkcs1`, `hpke_seal` and `hpke_export`,
   and the PSK, PSK id and sender key of every `hpke_*` function, must not be caller-chosen: it
   comes from the policy (a literal or a field) or from a capture of the destination's
   response. A key from `$input`, `$body`, `$query` or another request variable would let the
   caller encrypt the secret to itself, or pass as the sender of an authenticated HPKE mode.
8. A key derived from a secret is a secret: the output of `hkdf`, `hkdf_expand`,
   `concat_kdf`, `kbkdf_counter`, `kbkdf_ec_key`, `kerberos_dk` and `hpke_derive_key` is tainted when any input is, and then not
   controlled, since the caller chooses no byte of it (as with `ecdh`). So a plain hash of it
   stays tainted, a derivation cannot hand it back, and it may key an encryption whose
   output then stays tainted (it is not a *secret key*: some operation may derive the same
   key and use it where its output is seen). An HMAC or a signature of it is one-way as
   usual.
9. An argument that sets the output's length or where a cut falls must not be tainted:
   `random(n)`, the length of `pbkdf2_sha256`, `pbkdf2`, `hkdf`, `hkdf_expand`, `concat_kdf`,
   `kbkdf_counter`, `shake128`, `shake256`, `turboshake128`, `turboshake256`, `kt128`,
   `kt256`, `nfold`, `tls_exporter`, `hpke_export` and `hpke_receiver_export`, the tag length of
   `aes_ccm_encrypt`,
   the start and length of `slice`, the delimiters of `between`, the text `replace` looks
   for, the prefix list of `xml_c14n` (it sets which declarations come out), and the input of
   `uint_be` and `uint_le` (a decimal number is as long as the value is large). The length of the output, or whether the call fails, would give the secret back
   through `len`. The value being cut or searched may be a secret (`slice(key, "0", "4")`).
   `aead_ciphertext` and `aead_tag` take no length: they cut at the tag length the algorithm
   fixes (the CCM tag length is the argument above), counted from the end, so a secret in the
   message changes neither where the cut falls nor which bytes each part covers.
10. The input of `deflate`, `zlib_deflate` and `gzip_deflate` must not be tainted. A
    compressed length depends on how the input repeats itself: with chosen bytes next to a
    secret, each guess that matches part of the secret makes the output shorter, which is how
    CRIME and BREACH read secrets from compressed TLS records and HTTP bodies; even a secret
    alone, or beside text the policy fixes, comes out as long as its repetitions make it.
    `len` removes the taint and a request's size is seen on the wire, so a tainted compressed
    value cannot be kept from an observable place: compression of a secret is refused, not
    tracked. No scheme measured needs it (a SAML request holds no secret; its signature is
    made after compression). Decompression keeps the taint like a decoder (rule 1 covers a
    mixed input), and the output of `xml_c14n` is tainted when the document is.
    The input of `pgp_mpi` must not be tainted either: it drops leading zeros, so its length
    tells how many the value has.
11. The private value of `srp_public` and `srp_premaster` must be neither caller-chosen nor
    captured: a `random` of the policy or a field. `B` in `srp_premaster` and every argument
    of `srp_verify` must not be caller-chosen. `srp_x` is a key derived from the password
    (rule 8); `srp_premaster` is a secret whatever its arguments, of which nobody chooses a
    byte, like `ecdh`; `srp_u` and `srp_m1` are hashes (rule 3); `srp_public` and
    `srp_verify` are one-way. A mixed value may not reach `srp_u`, `srp_premaster` (`x`, the
    private value, `B`) or `srp_verify`, which fail on some inputs (rule 1).

The request components (`$header`, `$query_param`, `$target_uri`) are controlled and
caller-chosen like `$body`, so every rule above applies to them unchanged: a header value
signed with a secret key is the normal signing case, and a header value that meets a secret in
`slice`, a decoder or a key argument is refused like `$body` would be. `$port`, `$scheme` and
`$authority` come from the destination, like `$host`. `aead_ciphertext` and `aead_tag` have the
properties of the encryption they split (never a *secret key*). `ed25519_public`,
`ed448_public`, `ecdsa_public` and `rsa_public` remove the taint, like `hpke_public`, and keep
*guessable*.

A template that breaks rule 1, 2, 6, 7, 9, 10 or 11 is refused wherever it appears; rule 5 applies to the
`return` of an operation with no connection. A computed name carries the properties of its
template, so the rules hold across steps exactly as they do inside one template.

A short tainted value in a request (a byte cut by `slice`, a `u8` of a secret) is shorter
than the 4 bytes the reflection search needs; the rules above keep its position fixed by the
policy, so a caller cannot move it across the secret.

### Budgets

One operation may render at most 128 MiB in all, 1,000,000 PBKDF2 rounds and 32 signatures
and key agreements together.
Exceeding one is a `Budget` error before anything is logged or sent.
