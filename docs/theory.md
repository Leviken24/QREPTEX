# When is a set of probe clients enough?

Fix a finite client population C and a configuration space S. For a configuration s let v(s) in {0,1}^C record which clients
get post-quantum key exchange. A change s -> s' is a **loss** if some client c has v(s)_c = 1 and v(s')_c = 0. A probe set T
**flags** the change if some c in T does. T is **sound** if it flags every loss. T can never raise a false alarm relative to C,
because a probed loss is a loss.

Let V = { v(s) : s in S } and write <= for the coordinatewise order, v|T for the restriction to T.

**Theorem 1.** If any configuration may be edited into any other, these are equivalent:
1. T is sound.
2. For all v, w in V: v|T <= w|T implies v <= w.
3. Every client outside T is, on V, a monotone Boolean function of the outcomes of T.

*Proof.* (1 <=> 2) The change from v to w is a loss iff not v <= w, and is flagged iff not v|T <= w|T. Soundness says the first
implies the second, which is the contrapositive of 2. (2 => 3) Take c outside T. If v|T = w|T then v <= w and w <= v, so v_c = w_c, and
c is a function f of v|T. If v|T <= w|T then v_c <= w_c, so f is monotone. (3 => 2) If v|T <= w|T, each probed coordinate is ordered by
assumption and each other one by monotonicity, so v <= w. QED

**Corollary 1 (one client).** A single client t is sound iff every other client's outcome on V is constant or equal to t's.
*Proof.* The monotone functions of one Boolean variable are 0, 1 and the identity. QED

So two clients that each sometimes get PQ and ever disagree already rule out every single-client gate. This gives a general
reason for what Han (arXiv 2609.07849, Section 8.2) established for a census of SSH clients. Han notes that covering the minimal
capability classes is necessary but not sufficient; condition 3 is both.

**Theorem 2 (restricted edits).** If only the edits in E are possible, T is sound iff T meets
L(s, s') = { c : v(s)_c = 1, v(s')_c = 0 } for every (s, s') in E with L non-empty. The smallest sound T is a minimum hitting set of these.
*Proof.* T flags (s, s') iff T meets L(s, s'). QED

**What is computed.** `witness.py` keeps the inclusion-minimal loss sets, which is enough because meeting a set means meeting its supersets,
then searches by increasing size. The first size with a solution is the minimum. `witness_study.py` confirms the lower bound
a second way, by checking condition 2 on every smaller set.

**Scope.** V comes from `model.py`, which covers all ordered lists of up to six groups, every ':' or '/' separation, server preference on
or off, and TLS 1.3 on or off. HAProxy on OpenSSL 3.5 follows the same rule (`validate_haproxy.py`), so the sets carry over.
Soundness is relative to C and S. It says nothing about a client that was not recorded.

**Worked example.** With X25519MLKEM768 as the only hybrid, Firefox 162 differs from every other recorded client, because it sends
both an X25519 and a P-256 key. Its outcome is (OpenSSL 3.5 AND curl), a monotone function, so those two probes cover it. The outcome
would not be covered by either one alone.

## Relation to earlier work
- Finding a smallest set that meets a family of sets is standard in regression testing (Yoo and Harman's survey) and network probing
  (Natu, Sethi and Lloyd). Theorem 2 is an application of it, not a new technique.
- Natu et al. ask that every fault give a *different* result vector. Ours is a one-directional condition: only losses must show.
- The closest mathematics found is the dominance-based reduct (Susmaga, Slowinski, Greco, Matarazzo, 2000): a minimal attribute set,
  also found as a hitting set, that preserves the quality of sorting into classes. They note that dropping an attribute can create
  a dominance between objects that were incomparable. That is exactly the event Theorem 1 forbids.
- No statement of the monotone-function form (condition 3) was found in what was read. The proof is short, so the claim
  should be its use for this problem, not mathematical depth.
