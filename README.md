# Qryptex

[![tests](https://github.com/Leviken24/QREPTEX/actions/workflows/tests.yml/badge.svg)](https://github.com/Leviken24/QREPTEX/actions/workflows/tests.yml)

**Catches web server changes that quietly remove quantum-safe encryption.**

New web servers protect visitors with encryption that future quantum computers shouldn't be able to break. One line in a settings file can
take it away. The site keeps working, so nobody notices. Qryptex finds that line, names who is affected, repairs it, and stops it from coming back.

**[Watch the demo and try it on your own settings](https://leviken24.github.io/QREPTEX/)**

[![The demo video: a shop that looks the same while its encryption gets weaker](docs/watch.jpg)](https://leviken24.github.io/QREPTEX/)

## Proof in one picture
A real Chromium browser opened the same test shop on a real nginx server, before and after one line was added.

| Before | After adding `ssl_ecdh_curve secp384r1;` |
|---|---|
| ![The shop before](docs/before.jpg) | ![The shop after, looking identical](docs/after.jpg) |
| Key exchange: `X25519MLKEM768`, quantum-safe | Key exchange: `P-384`, the older kind |

## Use it
Needs Python 3.10 or later. Works with **nginx, Apache, HAProxy, Caddy and Traefik**.

```console
$ pip install git+https://github.com/Leviken24/QREPTEX
$ qryptex scan .
ERROR    shop/nginx.conf:8
         no quantum-safe group in this list, and the list replaces a default that has one
         fix: ssl_ecdh_curve X25519MLKEM768/secp384r1;
RISK  1 file read, 1 error, 0 warnings

$ qryptex fix . --write
```

**On every pull request:** it checks each changed settings file, blocks a change that costs someone protection, and marks the line.
[Here is a change it blocked](https://github.com/Leviken24/QREPTEX/commit/af482286a9b6dc5be00628f37746b3b56c488ee5).

```yaml
# .github/workflows/qryptex.yml
on: pull_request
jobs:
  qryptex:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with: { fetch-depth: 0 }
      - uses: Leviken24/QREPTEX@main
```

**While you type:** the [VS Code add-on](editor/vscode) underlines a risky line and repairs it with one click. [Download it](https://leviken24.github.io/QREPTEX/qryptex.vsix), then choose
"Install from VSIX" in the Extensions menu.

![VS Code underlines the risky line and offers to repair it](docs/editor.png)

**To share with others:** `qryptex report . -o report.html` writes a web page. [Here is a sample](https://leviken24.github.io/QREPTEX/sample-report.html).

**Before each commit:** with [pre-commit](https://pre-commit.com), add this repository and the hook `qryptex`. **In GitHub's Security tab:** upload the file from `qryptex scan . --sarif out.sarif`.

## The mistake it catches
| The line someone adds | What happens on OpenSSL 3.5 |
|---|---|
| `ssl_ecdh_curve secp384r1;` | Old hardening advice. It replaces a default that was already quantum-safe, so everyone loses it. |
| `ssl_prefer_server_ciphers on;` | With `X25519` listed first, Chrome and Firefox lose it, while Go and curl keep it. |
| `ssl_ecdh_curve X25519MLKEM768:X25519;` | Looks right and works in browsers. Clients that first send only an X25519 key, as Cloudflare's documentation describes, lose it. |
| `SSLProtocol all -TLSv1.3` (Apache) | Quantum-safe encryption only exists in TLS 1.3, so everyone loses it. |
| `curves x25519 secp256r1` (Caddy), `curvePreferences: [X25519]` (Traefik) | The list leaves out the quantum-safe group, so everyone loses it. Here the order never matters: servers written in Go always prefer that group if it is listed. |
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
- **Two ways to check.** `--static` predicts the result without a server. Without it, Qryptex starts your settings on a local copy of the server and performs real TLS handshakes.
- **A proven shortlist.** No single client is enough to test with. [A short proof](docs/theory.md) shows when a set of clients is, and the smallest
  set for the 15 recorded ones has five.

## Does this happen in real projects?
We replayed real nginx changes from public repositories, made after OpenSSL 3.5 came out.

| Files | Changes | Took protection from an out-of-the-box client |
|---|---|---|
| That set their own encryption group list | 388 | **62 (16%)** |
| Ordinary HTTPS files | 280 | **0** |

So the danger is for people who write their own list, often to make a site safer. The rules were fixed before the data was read: see [PROTOCOL.md](PROTOCOL.md).

**How far to trust it.** The predictor matched live servers in all 80,388 test connections: 22,000 on nginx, 37,708 on Apache, 11,000 on HAProxy, and 4,840 each on Caddy and Traefik.
The website's checker is tested against the Python tool on 2,800 generated settings files. `fix` is tested on 1,500 random lists: no client ends up worse off.

## More commands
```
qryptex files old.conf new.conf                  # test on a real local server
qryptex files --static old.conf new.conf         # predict instead, no server needed
qryptex git origin/main                          # every settings file changed on this branch
qryptex git origin/main HEAD --path nginx.conf   # one file, with the files it includes
qryptex snapshot host:443 -o before.json         # record a server you operate
qryptex diff before.json after.json
```
Exit status is 0 for no loss, 1 for a loss and 2 for "could not decide". `--clients` takes `default`, `all` (adds custom setups), `cloudflare`,
or `witness` (the shortlist). Real handshakes need the server itself (OpenSSL 3.5, Caddy 2.10, Traefik 3.5, or later); set `QRYPTEX_NGINX`, `QRYPTEX_HTTPD`, `QRYPTEX_HAPROXY`, `QRYPTEX_CADDY` or `QRYPTEX_TRAEFIK` to its path.

## Limits
- Only recent servers: OpenSSL 3.5, Caddy 2.10, Traefik 3.5, or later. HAProxy `crt-list` and conditional blocks are reported as undecided.
- Caddy's JSON format and imported files, and Traefik settings given as command-line flags, are not read.
- Apache `<IfDefine>`, macros and included files are not followed.
- `scan` and `fix` read one line at a time, so they can miss a setting that comes from an included file. Use `files` or `git --path` for the full picture.
- `git` compares files that exist on both sides. Use `scan` for new ones.
- QUIC, `stream` servers and session resumption are not modelled.
- Only the recorded clients are covered. Safari is not among them, and the Cloudflare client is built from documentation, not recorded.
- An address that exists only before the change is printed as GONE, and clients that can no longer connect as LOCKED OUT. Neither fails the check.

## What is where
`qryptex/` the tool · `docs/` the website and the proof · `editor/vscode/` the add-on · `examples/` · `tests/` · `experiments/` every measurement, with results in `data/`

## Related work
[Han, *Nothing Breaks*](https://arxiv.org/abs/2609.07849) named this problem and showed that no single client can check for it.
[pqassay](https://github.com/roei10101/pqassay) is another pull request check that uses several clients. Qryptex adds the condition for when a set
of clients is enough, the smallest such sets, and the replay of real changes.

## Licence
[MIT](LICENSE)
