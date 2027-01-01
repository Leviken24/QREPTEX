/* Browser version of Qryptex's predictor: nginx and HAProxy settings in, post-quantum outcome per client out.
   Ported from qryptex/model.py, view.py, static.py and haproxy.py; tests/test_demo.py checks that the two agree. */
(function (root) {
  const DEFAULT = "X25519MLKEM768/X25519:P-256/X448:P-384:P-521/ffdhe2048:ffdhe3072";
  const PQ = new Set(CODES.pq), ALIAS = CODES.alias;
  class Unusable extends Error {}

  function parseGroups(text) {
    if (!text || text === "auto") text = DEFAULT;
    const out = [], seen = new Set();
    for (const part of text.split("/")) {
      const tup = [];
      for (const tok of part.split(":")) {
        const optional = tok.slice(0, 2).includes("?"), name = tok.replace(/^[?*]+/, "");
        if (name.toUpperCase() === "DEFAULT" || name.startsWith("-")) throw new Unusable("“" + tok + "” inside a list is not supported");
        const g = Object.hasOwn(ALIAS, name.toLowerCase()) ? ALIAS[name.toLowerCase()] : null;
        if (!g) { if (optional) continue; throw new Unusable("unknown group “" + name + "”"); }
        if (!seen.has(g)) { seen.add(g); tup.push(g); }
      }
      if (tup.length) out.push(tup);
    }
    if (!out.length) throw new Unusable("empty group list");
    return out;
  }

  /* OpenSSL 3.5: first tuple shared with the client; inside it, a group whose key was already sent wins over one needing a retry. */
  function select(tuples, serverOrder, c) {
    for (const t of tuples)
      for (const offered of [c.shares, c.groups]) {
        const g = serverOrder ? t.find(x => offered.includes(x)) : offered.find(x => t.includes(x));
        if (g) return g;
      }
    return null;
  }
  function outcome(s, c) {
    if (!(s.tls13 && c.tls13 !== false)) return c.tls12 !== false ? "classical" : "fail";
    const g = select(s.tuples, s.serverOrder, c);
    return g === null ? "fail" : PQ.has(g) ? "pq" : "classical";
  }

  // ---- nginx
  const TLS = ["ssl_protocols", "ssl_ecdh_curve", "ssl_prefer_server_ciphers", "ssl_conf_command"];
  const TEMPLATE = /\{\{|\{%|<%|\$\{|\$[A-Za-z_]|@[A-Za-z_]+@|__[A-Z_]+__|%[A-Za-z_]+%/;
  function tokens(text) {
    const out = []; let i = 0;
    while (i < text.length) {
      const ch = text[i];
      if (/\s/.test(ch)) i++;
      else if (ch === "#") while (i < text.length && text[i] !== "\n") i++;
      else if ("{};".includes(ch)) { out.push({ p: ch }); i++; }
      else if (ch === '"' || ch === "'") {
        let s = ""; i++;
        while (i < text.length && text[i] !== ch) { if (text[i] === "\\" && text[i + 1] === ch) i++; s += text[i++]; }
        if (i >= text.length) throw new Unusable("a quote is never closed");
        i++; out.push({ w: s });
      } else {
        let s = "";
        while (i < text.length && !/[\s;]/.test(text[i]) && !(text[i] === "{" && text[i - 1] !== "$") && !(text[i] === "}" && !s.includes("${"))) s += text[i++];
        out.push({ w: s });
      }
    }
    return out;
  }
  function parseNginx(text) {
    const t = tokens(text); let i = 0;
    const block = top => {
      const ds = []; let words = [];
      for (;;) {
        const x = t[i++];
        if (!x) { if (!top) throw new Unusable("a { is never closed"); if (words.length) throw new Unusable("“" + words[0] + "” does not end with ;"); return ds; }
        if (x.w !== undefined) words.push(x.w);
        else if (x.p === ";") { if (words.length) ds.push({ d: words[0], a: words.slice(1) }); words = []; }
        else if (x.p === "{") { const d = { d: words[0], a: words.slice(1) }; words = []; d.b = block(false); ds.push(d); }
        else { if (top) throw new Unusable("there is a } too many"); if (words.length) throw new Unusable("“" + words[0] + "” does not end with ;"); return ds; }
      }
    };
    return block(true);
  }
  function walk(block, inherited, servers, ctx) {
    const own = {};
    for (const d of block) if (TLS.includes(d.d)) {
      if (d.a.some(a => TEMPLATE.test(a))) throw new Unusable("template value in " + d.d);
      if (d.d === "ssl_conf_command") { if (d.a.length && /^(groups|curves)$/i.test(d.a[0])) (own[d.d] = own[d.d] || []).push(d.a); }
      else own[d.d] = d.a;
    }
    const here = { ...inherited, ...own };
    if (ctx === "server") {
      const listens = block.filter(d => d.d === "listen" && d.a.length).map(d => d.a), rest = a => a.slice(1);
      const names = block.filter(d => d.d === "server_name").flatMap(d => d.a);
      const tls = listens.some(a => rest(a).includes("ssl") || rest(a).includes("quic")) || block.some(d => d.d === "ssl_certificate" || (d.d === "ssl" && d.a.join() === "on")) || Object.keys(own).length;
      if (tls) {
        let tl = listens.filter(a => rest(a).includes("ssl"));
        if (!tl.length) tl = listens.filter(a => a[0].split(":").pop() !== "80");
        if (!tl.length) tl = [["443"]];
        const set = new Map(tl.filter(a => !a[0].startsWith("unix:") && !rest(a).includes("quic")).map(a => [a[0].replaceAll("[::]:", ""), a.includes("default_server") || a.includes("default")]).map(x => [JSON.stringify(x), x]));
        const ls = [...set.values()].sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] - b[1]);
        servers.push({ listen: ls.length ? ls : [["443", false]], names, tls: here });
      }
    }
    for (const d of block) if (d.b && ["http", "server", "stream"].includes(d.d)) walk(d.b, d.d !== "stream" ? here : {}, servers, d.d);
    return here;
  }
  function extractNginx(text) {
    const ast = parseNginx(text), servers = []; let top = walk(ast, {}, servers, "main");
    if (!servers.length) {
      const http = ast.find(d => d.d === "http");
      if (!Object.keys(top).length && http) top = walk(http.b.filter(d => TLS.includes(d.d)), {}, [], "http");
      if (Object.keys(top).length) servers.push({ listen: [["443", true]], names: [], tls: top });
    }
    return servers;
  }
  const port = l => l.includes(":") ? l.split(":").pop() : /^\d+$/.test(l) ? l : "443";
  function sni(n) {
    if (n.startsWith("~") || n === "_" || n === "" || n.endsWith(".") || TEMPLATE.test(n)) return null;
    n = n.replace(/^\.+/, "").replaceAll("*", "wild");
    return /^[A-Za-z0-9._-]{1,253}$/.test(n) ? n : null;
  }
  function nginxServer(tls, own) {
    let groups = (tls.ssl_ecdh_curve || ["auto"])[0];
    for (const a of tls.ssl_conf_command || []) groups = a[1];
    return { tuples: parseGroups(groups), serverOrder: (tls.ssl_prefer_server_ciphers || ["off"])[0].toLowerCase() === "on",
      tls13: (own.ssl_protocols || ["TLSv1.2", "TLSv1.3"]).some(p => p.toLowerCase() === "tlsv1.3") };
  }
  /* Names on one listener get the DEFAULT server's groups, whatever their own block says. */
  function nginxEndpoints(view) {
    const by = new Map(), out = new Map();
    for (const s of view) for (const [l, d] of s.listen) { const p = port(l); if (!by.has(p)) by.set(p, []); by.get(p).push([s, d]); }
    for (const [p, ss] of by) {
      const dflt = (ss.find(x => x[1]) || ss[0])[0], names = new Map([[null, dflt]]);
      for (const [s] of ss) for (const n of s.names.map(sni)) if (!names.has(n)) names.set(n, s);
      for (const [n, s] of names) out.set(JSON.stringify([p, n]), nginxServer(dflt.tls, s.tls));
    }
    return out;
  }

  // ---- HAProxy
  const SECTIONS = new Set("global defaults frontend backend listen peers resolvers userlist program cache ring http-errors mailers log-forward fcgi-app crt-store traces log-profile acme healthcheck".split(" "));
  const VER = { "SSLv3": 0, "TLSv1.0": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4 };
  function isHaproxy(text) {
    const l = text.split("\n").map(x => x.trim()).find(x => x && !x.startsWith("#"));
    const w = l ? l.split(/\s+/)[0] : ""; return (SECTIONS.has(w) || w === ".if") && !w.endsWith("{");
  }
  function words(line) {
    const out = []; let cur = null, q = null;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (q) { if (c === q) q = null; else if (c === "\\" && q === '"' && '"\\'.includes(line[i + 1])) cur += line[++i]; else cur += c; }
      else if (c === "#") break;
      else if (/\s/.test(c)) { if (cur !== null) out.push(cur); cur = null; }
      else if (c === '"' || c === "'") { q = c; cur = cur || ""; }
      else if (c === "\\") cur = (cur || "") + (line[++i] || "");
      else cur = (cur || "") + c;
    }
    if (q) throw new Unusable("a quote is never closed");
    if (cur !== null) out.push(cur);
    return out;
  }
  function options(a) {
    const o = {};
    for (let i = 0; i < a.length; i++) {
      const w = a[i];
      if (["curves", "ecdhe", "ssl-min-ver", "ssl-max-ver"].includes(w) && i + 1 < a.length) o[w] = a[++i];
      else if (w.startsWith("force-tlsv1")) o["ssl-min-ver"] = o["ssl-max-ver"] = "TLSv1." + w.at(-1);
      else if (["no-tlsv13", "no-tlsv12", "prefer-client-ciphers"].includes(w)) o[w] = true;
      else if (w === "crt-list") { o[w] = true; i++; }
    }
    return o;
  }
  function extractHaproxy(text) {
    let sect = null; const dflt = {}, binds = [];
    for (const line of text.split("\n")) {
      if (line.includes("{%") || line.includes("<%")) throw new Unusable("template logic");
      const w = words(line); if (!w.length) continue;
      if (SECTIONS.has(w[0])) sect = w[0];
      else if (w[0] === ".if" || w[0] === ".elif") throw new Unusable("conditional blocks are not supported");
      else if (sect === "global" && w[0] === "ssl-default-bind-curves" && w.length > 1) dflt.curves = w[1];
      else if (sect === "global" && w[0] === "ssl-default-bind-options") Object.assign(dflt, options(w.slice(1)));
      else if ((sect === "frontend" || sect === "listen") && w[0] === "bind" && w.slice(2).includes("ssl")) {
        const own = options(w.slice(2));
        if (own["crt-list"]) throw new Unusable("crt-list can set groups per name and is not supported");
        for (const a of w[1].split(",")) if (!a.startsWith("quic")) binds.push([a.split(":").pop(), own]);
      }
    }
    return binds.map(([p, own]) => {
      const opts = { ...dflt, ...own };
      if (Object.values(opts).some(v => TEMPLATE.test(String(v)))) throw new Unusable("template value");
      return { port: p, opts };
    });
  }
  function haproxyEndpoints(view) {
    const out = new Map();
    for (const { port: p, opts: o } of view) {
      const k = JSON.stringify([p, null]); if (out.has(k)) continue;
      const lo = VER[o["ssl-min-ver"]] ?? 3, hi = VER[o["ssl-max-ver"]] ?? 4, ranged = "ssl-min-ver" in o || "ssl-max-ver" in o;
      out.set(k, { tuples: parseGroups(o.curves || o.ecdhe || "auto"), serverOrder: !o["prefer-client-ciphers"], tls13: lo <= 4 && 4 <= hi && (ranged || !o["no-tlsv13"]) });
    }
    return out;
  }

  function endpoints(text) {
    const hap = isHaproxy(text), view = hap ? extractHaproxy(text) : extractNginx(text);
    if (!view.length) throw new Unusable("no HTTPS server found");
    return { kind: hap ? "HAProxy" : "nginx", map: hap ? haproxyEndpoints(view) : nginxEndpoints(view) };
  }
  root.Qryptex = { Unusable, parseGroups, select, outcome, endpoints, PQ };
})(globalThis);
