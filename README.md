# Qryptex

Blocks nginx and HAProxy configuration changes that silently cost TLS clients post-quantum key exchange.

When such protection is lost nothing breaks: the handshake succeeds, the site works, and the grade stays the same.
Qryptex compares what a population of clients negotiates before and after a change, and fails the change if any client
that had a post-quantum group no longer gets one.

    python -m qryptex files old.conf new.conf                 # replay both on a local nginx
    python -m qryptex files --static old.conf new.conf        # no nginx needed, uses the OpenSSL model
    python -m qryptex git origin/main HEAD --path nginx.conf  # a pull request, includes followed
    python -m qryptex snapshot host:443 -o before.json        # a server YOU operate
    python -m qryptex diff before.json after.json

Exit status: 0 no loss, 1 loss, 2 could not decide. `--clients` picks `default` (out-of-the-box clients), `witness`
(the minimum set that is still sound for them), `all` (adds configured clients), `witness-all`, or `cloudflare` if the
server sits behind Cloudflare. That client is built from Cloudflare's documentation, not recorded.

Requires Python 3.10+ and `crossplane`. Replay also needs nginx on OpenSSL 3.5 or later (`QRYPTEX_NGINX`), or HAProxy
on the same (`QRYPTEX_HAPROXY`).

## Layout
- `qryptex/` the tool. `wire.py` probes, `model.py` OpenSSL's selection rule, `witness.py` exact minimum probe sets,
  `view.py` nginx parsing, `static.py` prediction without nginx.
- `experiments/` every measurement, `data/` its output, `PROTOCOL.md` the replay rules fixed before the data was seen.
- `docs/example-workflow.yml` a GitHub Actions check to copy. `docs/theory.md` the soundness theorem and its proof.

## What the edit histories show
| Public nginx edits since OpenSSL 3.5 | Edits | Cost an out-of-the-box client its post-quantum group |
|---|---|---|
| Ordinary TLS files | 280 | 0 |
| Files that set a TLS group list | 388 | 62 (16%) |

Behind Cloudflare, 102 or 103 of the same 388 edits (26%) are predicted to cost the Cloudflare-to-server leg its post-quantum group until
Cloudflare has scanned the server and chosen to send the hybrid first.

So the risk sits with people who write a group list, often to harden a site. It is not a property of nginx edits in general. Rules and
intervals are in `PROTOCOL.md`.

## Limits
nginx and HAProxy on OpenSSL 3.5+ only. HAProxy `crt-list` and conditional blocks are reported as undecided. QUIC listeners, `stream` servers and session resumption are not modelled. An endpoint that exists only
before the change is printed as GONE but does not fail the check. Safari was not recorded.
