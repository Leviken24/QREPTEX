# Qryptex

[![tests](https://github.com/Leviken24/QREPTEX/actions/workflows/tests.yml/badge.svg)](https://github.com/Leviken24/QREPTEX/actions/workflows/tests.yml)

**Catches web server changes that quietly remove quantum-safe encryption.**

New web servers protect visitors with encryption that future quantum computers shouldn't be able to break. One line in a settings file can
take it away. The site keeps working, so nobody notices. Qryptex compares your settings before and after a change, checks what each
browser and tool would get, and stops the change if anyone loses that protection.

![The demo page: six of nine visitors lose quantum-safe encryption after one switch is added](docs/demo.png)

## Try it
**In the browser:** download this repository and open `docs/index.html`. It needs no server, and your settings stay on your computer.

**On the command line** (Python 3.10 or later):

```console
$ pip install git+https://github.com/Leviken24/QREPTEX
$ qryptex files --static examples/before.conf examples/risky.conf
  LOST       port 443   Chromium                           pq -> classical  (no name sent, shop.example)
  LOST       port 443   Firefox 162                        pq -> classical  (no name sent, shop.example)
  ...
BLOCK  10 clients would lose post-quantum key exchange.
```

**On every pull request:** copy this into `.github/workflows/`.

```yaml
on: pull_request
jobs:
  qryptex:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: Leviken24/QREPTEX@main
        with: { path: nginx.conf }
```

## The mistake it catches
| The line someone adds | What happens on OpenSSL 3.5 |
|---|---|
| `ssl_ecdh_curve secp384r1;` | Old hardening advice. It replaces a default that was already quantum-safe, so everyone loses it. |
| `ssl_prefer_server_ciphers on;` | With `X25519` listed first, Chrome and Firefox lose it, while Go and curl keep it. |
| `ssl_ecdh_curve X25519MLKEM768:X25519;` | Looks right and works in browsers. Clients that first send only an X25519 key, as Cloudflare's documentation describes, lose it. |
| `ssl_ecdh_curve X25519MLKEM768/X25519:P-256:P-384;` | **Safe.** The `/` makes the server ask for the quantum-safe group first. Writing no line at all is also safe on nginx. |

## How it works
```mermaid
flowchart LR
  A[Settings before] --> C{What does each<br>client get?}
  B[Settings after] --> C
  D[15 recorded clients<br>Chromium, Firefox, curl, Go, Java...] --> C
  C -->|nobody loses| E[Pass]
  C -->|someone loses| F[Block, and name them]
```

- **Recorded clients.** Each client's real first message was captured, because clients that support the same encryption can still get different results.
- **Two ways to check.** `--static` predicts the result without a server. Without it, Qryptex starts your settings on a local nginx or HAProxy and performs real TLS handshakes.
- **A proven shortlist.** No single client is enough to test with. [A short proof](docs/theory.md) shows when a set of clients is, and the smallest
  set for the 15 recorded ones has five.

## Does this happen in real projects?
We replayed real nginx changes from public repositories, made after OpenSSL 3.5 came out.

| Files | Changes | Took protection from an out-of-the-box client |
|---|---|---|
| That set their own encryption group list | 388 | **62 (16%)** |
| Ordinary HTTPS files | 280 | **0** |

So the danger is for people who write their own list, often to make a site safer. The rules were fixed before the data was read: see [PROTOCOL.md](PROTOCOL.md).

**How far to trust it.** The predictor matched live nginx in all 22,000 test connections and live HAProxy in all 11,000. The demo page is tested
against the Python tool on 1,200 generated settings files.

## More commands
```
qryptex files old.conf new.conf                  # test on a real local nginx or HAProxy
qryptex git origin/main HEAD --path nginx.conf   # compare two commits, included files too
qryptex snapshot host:443 -o before.json         # record a server you operate
qryptex diff before.json after.json
```
Exit status is 0 for no loss, 1 for a loss and 2 for "could not decide". `--clients` takes `default`, `all` (adds custom setups), `cloudflare`,
or `witness` (the shortlist). Real handshakes need nginx or HAProxy on OpenSSL 3.5 or later; set `QRYPTEX_NGINX` or `QRYPTEX_HAPROXY` to its path.

## Limits
- Only servers on OpenSSL 3.5 or later. HAProxy `crt-list` and conditional blocks are reported as undecided.
- QUIC, `stream` servers and session resumption are not modelled.
- Only the recorded clients are covered. Safari is not among them, and the Cloudflare client is built from documentation, not recorded.
- An address that exists only before the change is printed as GONE, and clients that can no longer connect as LOCKED OUT. Neither fails the check.

## What is where
`qryptex/` the tool · `docs/` the demo page and the proof · `tests/` · `experiments/` every measurement, with results in `data/`

## Related work
[Han, *Nothing Breaks*](https://arxiv.org/abs/2609.07849) named this problem and showed that no single client can check for it.
[pqassay](https://github.com/roei10101/pqassay) is another pull request check that uses several clients. Qryptex adds the condition for when a set
of clients is enough, the smallest such sets, and the replay of real changes.
