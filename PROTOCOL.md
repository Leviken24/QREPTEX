# Replay protocol (written 2027-01-01, before any history was replayed)

**Question.** On real edits to public nginx configuration, how often does an edit cost some TLS client
post-quantum key exchange, and how do cheaper checks compare with probing the whole client population?

**Sample.** Public GitHub repositories returned by code search for nginx files that set `ssl_ecdh_curve`
or `ssl_conf_command Groups/Curves`. Forks and private repositories are excluded. History is read with git.
Clones that exceed the time limit are counted and reported, not silently dropped.

**Edit.** A non-merge commit that changes a file's *TLS view*: per `server` block, its `listen`,
`server_name`, `ssl_protocols`, `ssl_ecdh_curve`, `ssl_prefer_server_ciphers`, `ssl_conf_command`, after
inheritance from `http`. Edits with the same (before, after) view are counted once. Creating or deleting a file is
not an edit. Files whose TLS values contain template variables are excluded and counted.

**Replay.** Both views are run on nginx with OpenSSL 3.5 and a throw-away certificate. This asks what the edit does
*on a PQ-capable stack*. Edits older than OpenSSL 3.5 (8 April 2025) are therefore counterfactual and are
reported separately from later ones.

**Ground truth.** The edit is a *loss* if, for a server name present on both sides, any client in the
population gets PQ before and does not after.

**Compared checks.** (1) text search for `MLKEM`; (2) alert on any TLS view change; (3) each single client as the
only probe; (4) the minimum witness set computed offline from the configuration grammar, not from this sample.

**Floor.** At least 100 distinct edits, the floor the closest prior study failed to reach. If missed, no rate is claimed.

**Known limits fixed in advance.** Files are replayed alone, without their includes. Code search favours files that
mention the directive today, so files that dropped it are under-sampled. Agreement with the population says nothing
about clients outside it.

---
## Outcome and deviations (added after the replay)
- Floor met: 787 distinct edits replayed from 376 repositories (2,993 read, 3 timed out).
- Added after a dry run on 90 edits: the static-prediction baselines and the loss-cause labels. The ground truth, sample rule and floor did not change.
- At most 15 files per repository were followed. Views with over 200 server names were skipped.
- Sampling favours files that set `ssl_ecdh_curve` today, so edits that *add* it are over-represented. Loss rates describe this sample only.
- 11,928 file changes did not parse as nginx. In the cases inspected these were mostly other formats (hostapd, Puppet templates) or broken files.
- Edits cluster by repository (largest: 28), so the binomial intervals in the output are too narrow.

---
# HAProxy replay (rules written 2027-01-01 09:05 UTC, before any HAProxy history was read)
Same question, edit definition, ground truth and floor (100 distinct edits) as above, with these differences.
- **View.** Per TLS `bind` line in a `frontend` or `listen` section: port, `curves`, `ecdhe`, TLS version limits, `prefer-client-ciphers`,
  after the `ssl-default-bind-*` defaults. If two binds share a port, the first counts.
- **Two samples, reported separately**, to measure the skew seen with nginx. *Group sample*: files that set a group list today
  (`ssl-default-bind-curves`, `curves`, `ecdhe`). *General sample*: files with a TLS bind line, found without mentioning groups. A repository in
  both counts in the group sample only.
- Files with template logic, `crt-list` or conditional blocks are excluded and counted.
- Edits are split at 8 April 2025 as before. If a sample misses the floor, no rate is claimed for it.

## Outcome of the HAProxy replay
- **Floor missed in both samples:** 86 edits replayed in the group sample (1,099 repositories), 59 in the general sample (1,518). By the rule
  above no rate is claimed, and the search was not widened to reach 100.
- Raw counts: 4 of 86 and 2 of 59 edits cost a default client its post-quantum group; 8 and 2 with the configured clients.
- The general sample was meant to measure the nginx skew. It is too small to do so.
- The replay exposed a fault in the HAProxy model: `force-tlsv12` followed by `ssl-max-ver TLSv1.3` allows TLS 1.3, because the later option
  wins. Model, parser and validation were corrected and everything was rerun: 0 disagreements. The nginx results do not use this code.

---
# General nginx sample (rules written 2027-01-01 09:30 UTC, before any of its history was read)
**Question.** The first nginx sample was found by searching for group settings, so it over-represents files that touch them. How often does an
edit to an *ordinary* TLS-serving nginx file cost a client post-quantum key exchange?
- **Sample.** Public, non-fork repositories from code search for nginx files with a TLS server. No query mentions groups, curves or
  `ssl_conf_command`. The query list is fixed in `experiments/find_repos.py` (`nginx-general`). If more than 2,500 repositories are found,
  the first 2,500 by SHA-256 of the name are read. The list is not extended afterwards, whatever the result.
- **Overlap.** Repositories that are also in the group sample are kept, because removing them would bias this sample the other way. The overlap is reported.
- Edit definition, exclusions, replay, clients, ground truth and the 8 April 2025 split are unchanged.
- **Primary number.** Share of distinct edits since 8 April 2025 that cost at least one default client its post-quantum group.
- **Secondary.** The same for all clients and for all dates; and among only the edits that change a TLS setting, not just names or ports.
- **Intervals.** 95% bootstrap over repositories (10,000 draws, seed 1), since edits cluster by repository.
- **Floor.** 100 distinct edits for each rate, otherwise counts only.
- This is still public GitHub, not production. Files are still replayed without their includes, so a group list in an included file is not seen.

## Outcome of the general nginx sample
- 2,500 of the 4,216 repositories found were read, all without error; 98 are also in the group sample. 659 distinct edits, 629 replayed, from 348 repositories.
- **Primary: 0 of 280 edits** since 8 April 2025 (158 repositories) cost a default client its post-quantum group. The group sample gave 62 of 388
  (16%, 95% interval over repositories 12-20%).
- *Deviation:* the bootstrap planned above gives a zero-width interval when there are no events. Instead: no repository out of 158 had a loss, so
  at 95% confidence fewer than 1.9% of such repositories do. The Wilson interval over edits is 0-1.4%.
- Secondary: 1 of 280 with the configured clients (a flat list naming the hybrid). For all dates 15 of 629 (2.4%, 1.3-3.6%), of which 12 switch
  TLS 1.3 off and 3 write a classical-only list; all 15 predate OpenSSL 3.5.
- Only 75 recent edits change a TLS setting. That is below the floor, so counts only: 0 with default clients, 1 with configured ones.
- Added after seeing the result: only 11 of the 280 recent edits have a group list on either side, and 5 change it. That is the likely reason for the gap.
- Two faults in the static predictor were found and fixed: a `server_name` ending in a dot never matches, and nginx ignores case in
  `ssl_protocols`. Both samples were rerun and every count above stayed the same.

---
# A Cloudflare-type client (exploratory, added after the samples were read)
Built from Cloudflare's documentation, not recorded; sources and rules are in `experiments/cloudflare.py`, output in `data/cloudflare.json`.
- Before a zone is scanned (Free, Pro, Business) Cloudflare sends an X25519 share and only advertises the hybrid. The order of the advertised
  groups is not documented, so all 120 orders were tried: 8 distinct behaviours, which differ on 414 of 6,330 server settings.
- Of the 388 recent group-sample edits, 378 could be predicted. 102 or 103, depending on that order, cost this client its post-quantum group; 43 or 44 of
  those cost no default client anything. Once a scan has chosen the hybrid the number is 61. In the general sample it is 1 of 280, and 0 after such a scan.
- The five-client set is not sound for this client. Covering it in every possible order takes 8 probes (three hybrids).
- The model matched live nginx in 15,000 probes and live HAProxy in 7,500. This checks the servers, not that Cloudflare behaves as documented.
- Enterprise zones with no requirement set do not offer the hybrid, so no server edit can cost them one.
