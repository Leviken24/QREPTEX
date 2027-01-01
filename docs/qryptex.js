/* Browser version of Qryptex's predictor: nginx, Apache, HAProxy, Caddy and Traefik settings in, post-quantum outcome per client out.
   Ported from qryptex/model.py, view.py, static.py, apache.py, haproxy.py and goservers.py; tests/test_demo.py checks that the two agree. */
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
  /* Go's TLS library (Caddy, Traefik) ignores the order of the list: a shared post-quantum group always wins. */
  const GO = ["X25519MLKEM768", "P256MLKEM768", "P384MLKEM1024", "MLKEM1024", "P-384", "P-521", "X25519", "P-256"];
  function selectGo(groups, c) {
    const both = GO.filter(g => groups.includes(g) && c.groups.includes(g)), rank = g => (PQ.has(g) ? 0 : 2) + (c.shares.includes(g) ? 0 : 1);
    return both.length ? both.reduce((a, b) => rank(b) < rank(a) ? b : a) : null;
  }
  const pick = (s, c) => s.go ? selectGo(s.tuples[0], c) : select(s.tuples, s.serverOrder, c);
  function outcome(s, c) {
    if (s.go && !(s.tls13 && c.tls13 !== false)) return c.tls12 !== false && s.tuples[0].some(g => !PQ.has(g) && c.groups.includes(g)) ? "classical" : "fail";
    if (!(s.tls13 && c.tls13 !== false)) return c.tls12 !== false ? "classical" : "fail";
    const g = pick(s, c);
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

  // ---- Apache
  const isApache = text => /^\s*(<VirtualHost\b|SSL(Engine|Protocol|CipherSuite|HonorCipherOrder|OpenSSLConfCmd|CertificateFile)\s)/im.test(text);
  const ALL = ["tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"];
  function protocols(args) {
    let on = new Set();
    for (const a of args) {
      const sign = "+-".includes(a[0]) ? a[0] : "", w = (sign ? a.slice(1) : a).toLowerCase();
      const set = w === "all" ? ALL : [...ALL, "sslv3"].includes(w) ? [w] : w === "sslv2" ? [] : null;
      if (!set) throw new Unusable("unknown protocol “" + a + "”");
      if (sign === "-") set.forEach(x => on.delete(x)); else { if (!sign) on = new Set(); set.forEach(x => on.add(x)); }
    }
    return [...on];
  }
  function apacheWords(l) {
    const out = []; let cur = null, q = null;
    for (const c of l) {
      if (q) { if (c === q) q = null; else cur += c; }
      else if (c === '"' || c === "'") { q = c; cur = cur || ""; }
      else if (/\s/.test(c)) { if (cur !== null) out.push(cur); cur = null; }
      else cur = (cur || "") + c;
    }
    if (q) throw new Unusable("a quote is never closed");
    if (cur !== null) out.push(cur);
    return out;
  }
  const addr = x => { const m = /^(.*):(\d+)$/.exec(x), h = m ? m[1] : x, p = m ? m[2] : "443"; return ["*", "_default_", "", "[::]", "0.0.0.0"].includes(h) ? p : h + ":" + p; };
  function extractApache(text) {
    const base = {}, hosts = [], stack = []; let cur = null, buf = "";
    for (const raw of text.split("\n")) {
      if (raw.endsWith("\\")) { buf += raw.slice(0, -1); continue; }
      const l = (buf + raw).trim(); buf = "";
      if (!l || l.startsWith("#")) continue;
      if (l.startsWith("</")) {
        const tag = l.slice(2).replace(/[> ]+$/, "").toLowerCase(), top = stack.pop();
        if (!top || top[0] !== tag) throw new Unusable("</" + tag + "> has no start");
        if (tag === "virtualhost") cur = null;
        continue;
      }
      if (l.startsWith("<")) {
        const m = /^<(\S+?)(?:\s+(.*?))?\s*>$/.exec(l);
        if (!m) throw new Unusable("can’t read “" + l.slice(0, 40) + "”");
        const tag = m[1].toLowerCase(), arg = (m[2] || "").trim();
        stack.push([tag, arg.replace(/^"+|"+$/g, "").toLowerCase()]);
        if (tag === "virtualhost") {
          if (cur) throw new Unusable("one VirtualHost is inside another");
          cur = { listen: arg.replaceAll('"', "").split(/\s+/).filter(Boolean), names: [] }; hosts.push(cur);
        }
        continue;
      }
      const w = apacheWords(l); if (!w.length) continue;
      const d = w[0].toLowerCase(), a = w.slice(1);
      if (d === "servername" && cur) cur.names.push(...a.map(x => x.toLowerCase().replace(/^[a-z]+:\/\//, "").split(":")[0]));
      if (d === "serveralias" && cur) cur.names.push(...a.map(x => x.toLowerCase()));
      if (d === "use" || d === "sslpolicy") throw new Unusable(w[0] + " is not supported");
      if (!["sslengine", "sslprotocol", "sslhonorcipherorder", "sslopensslconfcmd", "sslcertificatefile"].includes(d) || !a.length) continue;
      for (const [tag, arg] of stack) if (["ifdefine", "ifversion", "if", "macro", "iffile", "ifdirective", "ifsection"].includes(tag) || (tag === "ifmodule" && !["mod_ssl.c", "ssl_module"].includes(arg))) throw new Unusable(w[0] + " inside <" + tag + "> is not supported");
      if (d !== "sslcertificatefile" && a.some(x => /\$\{|\{\{|\{%|<%/.test(x))) throw new Unusable("template value in " + w[0]);
      const o = cur || base, v = a[0].toLowerCase();
      if (d === "sslengine") o.engine = v !== "off";
      else if (d === "sslprotocol") o.protocol = protocols(a);
      else if (d === "sslhonorcipherorder") o.pref = v === "on";
      else if (d === "sslcertificatefile") o.cert = true;
      else if (a.length > 1) {
        if (v === "groups" || v === "curves") o.groups = a[1];
        else if (["protocol", "minprotocol", "maxprotocol", "options"].includes(v)) throw new Unusable("SSLOpenSSLConfCmd " + a[0] + " is not supported");
      }
    }
    if (stack.length) throw new Unusable("<" + stack.at(-1)[0] + "> is never closed");
    const keys = ["groups", "protocol", "pref"], pick = h => Object.fromEntries(keys.map(k => [k, h[k] ?? base[k]])), out = [];
    for (const h of hosts) {
      const on = h.engine ?? base.engine, ls = h.listen.map(addr);
      if (on === false || (on === undefined && !(ls.some(x => x.endsWith("443")) || h.cert || keys.some(k => k in h)))) continue;
      out.push({ listen: ls, names: h.names, ...pick(h) });
    }
    if (!hosts.length && keys.some(k => k in base)) out.push({ listen: ["443"], names: [], ...pick({}) });
    return out;
  }
  /* A name's groups come from the first virtual host on its address. Its own block only decides TLS versions, and may add server order. */
  function apacheEndpoints(view) {
    const by = new Map(), out = new Map();
    for (const h of view) { parseGroups(h.groups); for (const l of new Set(h.listen)) { if (!by.has(l)) by.set(l, []); by.get(l).push(h); } }
    const probe = n => { n = n.replaceAll("*", "wild").replaceAll("?", "x"); return /^[a-z0-9._-]{1,253}$/.test(n) && !n.endsWith(".") ? n : null; };
    const match = (x, n) => x === n || (/[*?]/.test(x) && new RegExp("^" + x.replace(/[.+^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*").replaceAll("?", ".") + "$").test(n));
    for (const [l, hs] of by) for (const n of new Set([null, ...hs.flatMap(h => h.names.map(probe)).filter(x => x !== null)])) {
      const f = hs[0], h = n === null ? f : hs.find(h => h.names.some(x => match(x, n))) || f, p = h.protocol ?? f.protocol;
      out.set(JSON.stringify([l, n]), { tuples: parseGroups(f.groups), serverOrder: !!(f.pref || h.pref), tls13: !p || p.includes("tlsv1.3") });
    }
    return out;
  }

  // ---- Caddy and Traefik
  const CADDY = ["x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"], HOLE = /\{\{|\{%|<%|\{\$|\{env\.|\$\{/;
  const NGINX_WORDS = ["server", "http", "events", "stream", "upstream", "location", "map", "geo", "types", "mail", "if", "split_clients"];
  function goGroup(n) {
    const g = { curvep256: "P-256", curvep384: "P-384", curvep521: "P-521" }[n.toLowerCase()] || (Object.hasOwn(ALIAS, n.toLowerCase()) ? ALIAS[n.toLowerCase()] : null);
    if (!GO.includes(g)) throw new Unusable("unknown curve “" + n + "”");
    return g;
  }
  const goServer = (groups, tls13) => ({ go: true, tuples: [GO.filter(g => groups.includes(g))], serverOrder: true, tls13 });
  function isCaddy(text) {
    for (let l of text.split("\n")) {
      l = l.replace(/(^|\s)#.*/, "").trim();
      if (l) return !l.endsWith(";") && !l.startsWith("<") && (l === "{" || (l.endsWith("{") && !NGINX_WORDS.includes(l.split(/\s+/)[0].replace(/\{+$/, ""))) ||
        (/^(https?:\/\/)?(\*\.)?[\w.-]*(:\d+)?(\s*,\s*\S+)*$/.test(l) && (/[.:]/.test(l) || l === "localhost")));
    }
    return false;
  }
  function caddyWords(line) {
    const out = []; let cur = null, q = null;
    for (const c of line) {
      if (q) { if (c === q) q = null; else cur += c; }
      else if ((c === '"' || c === "`") && cur === null) { q = c; cur = ""; }
      else if (/\s/.test(c)) { if (cur !== null) out.push(cur); cur = null; }
      else if (c === "#" && cur === null) break;
      else cur = (cur || "") + c;
    }
    if (q) throw new Unusable("a quoted text over several lines is not supported");
    if (cur !== null) out.push(cur);
    return out;
  }
  function caddyBlocks(text) {
    const top = [], stack = [top];
    for (const l of text.split("\n")) {
      const w = caddyWords(l); if (!w.length) continue;
      if (w.some(x => x.startsWith("<<"))) throw new Unusable("a heredoc is not supported");
      if (w.length === 1 && w[0] === "}") { if (stack.length === 1) throw new Unusable("there is a } too many"); stack.pop(); continue; }
      const kids = w.at(-1) === "{" ? [] : null;
      stack.at(-1).push([kids ? w.slice(0, -1) : w, kids]); if (kids) stack.push(kids);
    }
    if (stack.length > 1) throw new Unusable("a { is never closed");
    return top;
  }
  function caddySites(text) {
    let top = caddyBlocks(text); const snip = w => w.length === 1 && /^\(.+\)$/.test(w[0]);
    if (top.length && !top[0][0].length) top = top.slice(1);
    const snippets = new Map(top.filter(([w, k]) => k && snip(w)).map(([w, k]) => [w[0].slice(1, -1), k]));
    let sites = top.filter(([w, k]) => k && !snip(w)), loose = top.filter(([w, k]) => !k && w[0] !== "import");
    if (loose.length && (!sites.length || top[0] === loose[0])) { sites = [[top[0][0], top.slice(1)]]; loose = []; }
    if (loose.length) throw new Unusable("“" + loose[0][0].join(" ").slice(0, 40) + "” is outside a site");
    const expand = (ds, depth = 0) => ds.flatMap(([w, k]) => {
      if (w[0] !== "import") return [[w, k]];
      if (w.length !== 2 || !snippets.has(w[1]) || depth > 8) { if (w.length > 1 && snippets.has(w[1])) throw new Unusable("import with arguments is not supported"); return []; }
      return expand(snippets.get(w[1]), depth + 1);
    });
    const out = [];
    for (const [w, kids] of sites) {
      let curves = null, max = null;
      for (const [d, sub] of expand(kids)) if (d[0] === "tls" && sub && sub.length) for (const [x] of expand(sub)) {
        if (["curves", "protocols"].includes(x[0]) && x.some(y => HOLE.test(y))) throw new Unusable("template value in " + x[0]);
        if (x[0] === "curves" && x.length > 1) curves = (curves || []).concat(x.slice(1)); else if (x[0] === "protocols" && x.length > 2) max = x[2];
      }
      for (const a of w.join(" ").replaceAll(",", " ").split(/\s+/).filter(Boolean)) {
        if (HOLE.test(a)) throw new Unusable("template value in a site address");
        const m = /^(?:(https?):\/\/)?([^:/]*)(?::(\d+))?(\/.*)?$/.exec(a.toLowerCase());
        if (!m) throw new Unusable("site address “" + a + "” is not supported");
        if (m[1] !== "http" && m[3] !== "80") out.push({ port: m[3] || "443", host: m[2], curves, max });
      }
    }
    return out;
  }
  function caddyEndpoints(view) {
    const out = new Map();
    for (const o of view) {
      const k = JSON.stringify([o.port, o.host.replaceAll("*", "wild") || null]); if (out.has(k)) continue;
      for (const c of o.curves || []) if (!CADDY.includes(c)) throw new Unusable("Caddy does not know the curve “" + c + "”");
      out.set(k, goServer(o.curves ? o.curves.map(goGroup) : ["X25519MLKEM768", "X25519", "P-256"], o.max !== "tls1.2"));
    }
    return out;
  }
  const isTraefik = text => /curvePreferences|VersionTLS1|kind:\s*["']?TLSOption\b|^\s*(entryPoints|routers)\s*:|^\s*\[+(tls|http)\./m.test(text);
  const dict = x => x && typeof x === "object" && !Array.isArray(x) ? x : {};
  function traefikOptions(text) {
    if (HOLE.test(text)) throw new Unusable("template logic");
    if (/^\s*\[/m.test(text) && !/^\s*[\w-]+:(\s|$)/m.test(text)) throw new Unusable("Traefik’s TOML format works only in the command-line tool");
    let docs; try { docs = jsyaml.loadAll(text); } catch (e) { throw new Unusable("the YAML can’t be read: " + String(e.reason || e.message)); }
    const opts = new Map(), use = new Map(), add = (n, o) => {
      o = dict(o); const c = o.curvePreferences ?? null;
      if (c !== null && !(Array.isArray(c) && c.every(x => typeof x === "string"))) throw new Unusable("curvePreferences is not a list of names");
      opts.set(n, { curves: c && c.length ? c : null, max: o.maxVersion });
    };
    for (const d of docs.map(dict)) {
      if (d.kind === "TLSOption") { add(String(dict(d.metadata).name ?? "default"), d.spec); continue; }
      if ("kind" in d) continue;
      for (const [n, o] of Object.entries(dict(dict(d.tls).options))) add(n, o);
      for (const [n, r] of Object.entries(dict(dict(d.http).routers))) { const t = dict(r).tls; if (t) use.set("router " + n, String(dict(t).options ?? "default").split("@")[0]); }
    }
    const out = new Map(); if (!opts.size && !use.size) return out;
    if (!opts.has("default")) opts.set("default", { curves: null });
    for (const [r, o] of use) if (!opts.has(o)) throw new Unusable("the TLS options “" + o + "” are in another file");
    for (const [n, o] of [...[...opts].map(([n, o]) => ["options " + n, o]), ...[...use].map(([r, o]) => [r, opts.get(o)])])
      out.set(JSON.stringify(["443", n]), goServer(o.curves ? o.curves.map(goGroup) : GO.filter(g => g !== "MLKEM1024"), !["VersionTLS10", "VersionTLS11", "VersionTLS12"].includes(o.max)));
    return out;
  }

  function kindOf(text, name = "") {
    name = name.toLowerCase();
    return isHaproxy(text) ? "HAProxy" : name.includes("caddyfile") ? "Caddy" : isApache(text) ? "Apache" : isTraefik(text) || /\.(ya?ml|toml)$/.test(name) ? "Traefik" : isCaddy(text) ? "Caddy" : "nginx";
  }
  function endpoints(text, name) {
    const kind = kindOf(text, name);
    if (kind === "Traefik") { const map = traefikOptions(text); if (!map.size) throw new Unusable("no TLS options found"); return { kind, map }; }
    const [read, map] = { HAProxy: [extractHaproxy, haproxyEndpoints], Apache: [extractApache, apacheEndpoints], Caddy: [caddySites, caddyEndpoints], nginx: [extractNginx, nginxEndpoints] }[kind], view = read(text);
    if (!view.length) throw new Unusable("no HTTPS server found");
    return { kind, map: map(view) };
  }
  root.Qryptex = { Unusable, parseGroups, select, pick, outcome, endpoints, kindOf, goGroup, goServer, protocols, CADDY, HOLE, TEMPLATE, ALIAS, PQ };
})(globalThis);
