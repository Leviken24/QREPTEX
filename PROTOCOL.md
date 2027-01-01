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
