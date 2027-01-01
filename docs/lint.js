/* Finds and repairs the risky lines. Ported from qryptex/lint.py; tests/test_demo.py checks that the two agree. Needs clients.js and qryptex.js. */
(function (root) {
  const Q = root.Qryptex, HYBRID = "X25519MLKEM768", CLASSICAL = ["X25519", "P-256", "P-384"];
  const LIST = { nginx: /((?:^|[\s;{])(?:ssl_ecdh_curve|ssl_conf_command\s+(?:groups|curves))\s+["']?)([^"';\s]+)(?=["']?\s*;)/i, HAProxy: /((?:^\s*ssl-default-bind-curves|\s(?:curves|ecdhe))\s+["']?)([^"'\s]+)/, Apache: /(^\s*SSLOpenSSLConfCmd\s+"?(?:groups|curves)"?\s+["']?)([^"'\s]+)/i };
  const PROTO = { nginx: /((?:^|[\s;{])ssl_protocols\s+)([^;#]+?)(?=\s*;)/, Apache: /(^\s*SSLProtocol\s+)(.+?)(?=\s*$)/i };
  const PREF = { nginx: /(?:^|[\s;{])ssl_prefer_server_ciphers\s+on\s*;/im, Apache: /^\s*SSLHonorCipherOrder\s+on\b/im };
  const HA_OFF = /\s+(?:no-tlsv13|force-tlsv1[012]|ssl-max-ver\s+TLSv1\.[012])(?=\s|$)/g;
  const GO_LIST = { Caddy: /(^\s*curves\s+)([^#]+?)(?=\s*(?:#|$))/, Traefik: /(^\s*(?:-\s+)?["']?curvePreferences["']?\s*[:=]\s*\[)([^\]#]*)(?=\])/ };
  const GO_MAX = { Caddy: /(^\s*protocols\s+tls1\.2\s+)(tls1\.2)\b/, Traefik: /(^\s*(?:-\s+)?maxVersion\s*[:=]\s*["']?)(VersionTLS1[012])\b/ };
  const ITEM = /^(\s*)-\s+(["']?)([\w-]+)\2\s*(?:#.*)?$/, NO13 = "TLS 1.3 is switched off, and quantum-safe groups need it", NONE = "no quantum-safe group in this list, and the list replaces a default that has one";
  const capable = DEFAULTS.filter(n => CLIENTS[n].groups.some(g => Q.PQ.has(g)));
  const losing = s => capable.filter(n => Q.outcome(s, CLIENTS[n]) !== "pq"), few = l => l.slice(0, 4).join(", ") + (l.length > 4 ? "..." : "");
  const blank = l => l.replace(/(^|\s)#.*/, (m, a) => a + " ".repeat(m.length - a.length)), strip = t => t.replace(/^[?*]+/, "");
  const put = (l, m, v) => { const at = m.index + m[1].length; return l.slice(0, at) + v + l.slice(at + m[2].length); };
  function safeList(value) {
    const known = value.split(/[:/]/).filter(Boolean).map(t => [strip(t), Q.ALIAS[strip(t).toLowerCase()]]);
    const old = known.filter(([, g]) => g && !Q.PQ.has(g)).map(x => x[0]), extra = known.filter(([, g]) => Q.PQ.has(g) && g !== HYBRID).map(x => x[0]);
    return [HYBRID, ...(extra.length ? [extra.join(":")] : []), (old.length ? old : CLASSICAL).join(":")].join("/");
  }
  function checkGo(text, k) {
    const lines = text.split("\n"), quiet = lines.map(blank), out = [], add = (i, level, problem, fixed = null) => out.push({ line: i + 1, level, problem, fixed });
    const judge = (i, names, fixed) => {
      let gs; try { gs = names.map(Q.goGroup); } catch (e) { return add(i, "error", "the server rejects this list: " + e.message); }
      const odd = k === "Caddy" ? [...new Set(names)].filter(n => !Q.CADDY.includes(n)).sort() : [];
      if (odd.length) return add(i, "error", "Caddy rejects this list: it does not know " + odd.join(", "));
      const lost = losing(Q.goServer(gs, true));
      if (!gs.some(g => Q.PQ.has(g))) add(i, "error", NONE, fixed);
      else if (lost.length) add(i, "error", `the list leaves ${lost.length} clients with an older group or none: ${few(lost)}`, fixed);
      else if (gs.every(g => Q.PQ.has(g))) add(i, "warning", "clients without a quantum-safe group cannot connect at all");
    };
    quiet.forEach((l, i) => {
      let m = GO_LIST[k].exec(l);
      if (m && !Q.HOLE.test(m[2])) {
        if (k === "Caddy") judge(i, m[2].trim().split(/\s+/), put(lines[i], m, "x25519mlkem768 " + m[2]));
        else { const raw = m[2].split(",").map(x => x.trim()).filter(Boolean), q = raw.length && /["']/.test(raw[0][0]) ? raw[0][0] : ""; if (raw.length) judge(i, raw.map(x => x.replace(/^["']+|["']+$/g, "")), put(lines[i], m, q + HYBRID + q + ", " + m[2])); }
      } else if (k === "Traefik" && /^\s*(?:-\s+)?["']?curvePreferences["']?\s*:\s*$/.test(l)) {
        const items = [];
        for (let j = i + 1; j < quiet.length && (!quiet[j].trim() || ITEM.test(quiet[j])); j++) if (quiet[j].trim()) items.push(ITEM.exec(quiet[j]));
        const cr = lines[i].endsWith("\r") ? "\r" : "";
        if (items.length && !Q.HOLE.test(text)) judge(i, items.map(x => x[3]), lines[i].replace(/\r+$/, "") + "\n" + items[0][1] + "- " + items[0][2] + HYBRID + items[0][2] + cr);
      }
      m = GO_MAX[k].exec(l);
      if (m) add(i, "error", NO13, put(lines[i], m, m[2].slice(0, -1) + "3"));
    });
    return out;
  }
  function check(text, k) {
    if (k in GO_LIST) return checkGo(text, k);
    const lines = text.split("\n"), quiet = lines.map(l => k === "Apache" ? (l.trimStart().startsWith("#") ? "" : l) : blank(l)), body = quiet.join("\n"), out = [];
    const pref = k === "HAProxy" ? !body.includes("prefer-client-ciphers") : PREF[k].test(body);
    quiet.forEach((l, i) => {
      let fixed = lines[i]; const found = []; let m = LIST[k].exec(l);
      if (m && !Q.TEMPLATE.test(m[2]) && m[2].toLowerCase() !== "auto") {
        let t = null; try { t = Q.parseGroups(m[2]); } catch (e) { if (!(e instanceof Q.Unusable)) throw e; found.push(["error", "OpenSSL 3.5 rejects this list: " + e.message, false]); }
        if (t) {
          const flat = t.flat(), s = { tuples: t, serverOrder: pref, tls13: true }, lost = losing(s);
          if (!flat.some(g => Q.PQ.has(g))) found.push(["error", NONE, true]);
          else if (lost.length) found.push(["error", `the order gives ${lost.length} of ${capable.length} clients an older group: ${few(lost)}`, true]);
          else if (DOCUMENTED.some(n => Q.outcome(s, CLIENTS[n]) !== "pq")) found.push(["warning", "clients that first send only an X25519 key keep the older group, as Cloudflare does by its documentation", true]);
          if (flat.every(g => Q.PQ.has(g))) found.push(["warning", "clients without a quantum-safe group cannot connect at all", true]);
          if (found.some(f => f[2])) fixed = put(fixed, m, safeList(m[2]));
        }
      }
      if (k === "HAProxy") {
        const w = l.trim().split(/\s+/)[0], off = [...l.matchAll(HA_OFF)][0];
        if (["bind", "ssl-default-bind-options"].includes(w) && off && !/ssl-max-ver\s+TLSv1\.3\b.*$/.test(l.slice(off.index + off[0].length))) { found.push(["error", NO13, true]); fixed = fixed.replace(HA_OFF, ""); }
      } else if ((m = PROTO[k].exec(l)) && !Q.TEMPLATE.test(m[2])) {
        let ok = true; try { ok = (k === "Apache" ? Q.protocols(m[2].trim().split(/\s+/)) : m[2].toLowerCase().split(/\s+/)).includes("tlsv1.3"); } catch (e) { if (!(e instanceof Q.Unusable)) throw e; }
        if (!ok) { found.push(["error", NO13, true]); const n = PROTO[k].exec(k === "Apache" ? fixed : blank(fixed)), at = n.index + n[1].length + n[2].length; fixed = fixed.slice(0, at) + (k === "Apache" ? " +TLSv1.3" : " TLSv1.3") + fixed.slice(at); }
      }
      for (const [level, problem, can] of found) out.push({ line: i + 1, level, problem, fixed: can && fixed !== lines[i] ? fixed : null });
    });
    return out;
  }
  function fix(text, k) {
    for (let n = 0; n < 4; n++) {
      const todo = check(text, k).filter(r => r.fixed !== null); if (!todo.length) break;
      const lines = text.split("\n"); for (const r of todo) lines[r.line - 1] = r.fixed; text = lines.join("\n");
    }
    return text;
  }
  const NAME = /(\.(conf|cfg|vhost|nginx|ya?ml|toml|caddyfile)$)|caddyfile|nginx|haproxy|apache|httpd|sites-(available|enabled)/i;
  const HINT = /ssl_(ecdh_curve|protocols|certificate|conf_command)|listen\s+\S*443|\bbind\b.*\bssl\b|ssl-default-bind|SSLEngine|SSLProtocol|SSLOpenSSLConfCmd|SSLCertificateFile|curvePreferences|VersionTLS1|kind:\s*TLSOption|^\s*curves\s+\w|^\s*protocols\s+tls1|^\s*tls\s+\S+[^;]*$/im;
  const isConfig = (path, text) => NAME.test(path) && HINT.test(text);
  Object.assign(Q, { isConfig, check, fix, safeList });
})(globalThis);
