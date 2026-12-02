/*
   test/run.js - regression tests for the hand-written crypto, parsers and sanitisers.
   No dependencies: `node test/run.js` (Node 20+). Loads the real app files into a
   minimal DOM stand-in and drives the tools the way a user would. Exit code 1 on failure.
*/
'use strict';
var fs = require('fs'), path = require('path'), vm = require('vm'), nc = require('crypto');
var ROOT = path.join(__dirname, '..');
var fails = 0, passes = 0;
function ok(cond, name) { if (cond) passes++; else { fails++; console.log('FAIL ' + name); } }
function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
async function until(fn, ms) { for (var t = 0; t < (ms || 3000); t += 20) { if (fn()) return true; await sleep(20); } return false; }

/* ---- Minimal DOM stand-in: just what the tool builders use ---- */
function Node(tag) {
  this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.listeners = {};
  this.className = ''; this._text = ''; this.style = {}; this.hidden = false; this.disabled = false;
  if (this.tagName === 'INPUT') this.value = '';
  var self = this;
  this.classList = {
    contains: function (c) { return self.className.split(' ').indexOf(c) >= 0; },
    toggle: function (c, on) { var a = self.className.split(' ').filter(Boolean), i = a.indexOf(c); if (on === undefined) on = i < 0; if (on && i < 0) a.push(c); if (!on && i >= 0) a.splice(i, 1); self.className = a.join(' '); },
    add: function () { for (var i = 0; i < arguments.length; i++) this.toggle(arguments[i], true); },
    remove: function () { for (var i = 0; i < arguments.length; i++) this.toggle(arguments[i], false); }
  };
}
Node.prototype.setAttribute = function (k, v) { this.attrs[k] = v; if (k === 'placeholder' || k === 'title' || k === 'type' || k === 'value') this[k] = v; };
Node.prototype.getAttribute = function (k) { return this.attrs[k]; };
Node.prototype.removeAttribute = function (k) { delete this.attrs[k]; };
Node.prototype.appendChild = function (c) { this.children.push(c); c.parentNode = this; return c; };
Node.prototype.insertBefore = function (c, ref) { var i = this.children.indexOf(ref); if (i < 0) this.children.push(c); else this.children.splice(i, 0, c); c.parentNode = this; return c; };
Node.prototype.addEventListener = function (t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); };
Node.prototype.dispatchEvent = function (e) { for (var n = this; n; n = e.bubbles ? n.parentNode : null) (n.listeners[e.type] || []).forEach(function (f) { f(e); }); return true; };
Node.prototype.fire = function (t, extra) { var e = Object.assign({ target: this, preventDefault: function () {}, stopPropagation: function () {} }, extra || {}); (this.listeners[t] || []).forEach(function (f) { f(e); }); };
Node.prototype.focus = function () {};
Node.prototype.closest = function (sel) { var c = sel.replace('.', ''); for (var n = this; n; n = n.parentNode) if (n.classList && n.classList.contains(c)) return n; return null; };
Object.defineProperty(Node.prototype, 'options', { get: function () { var out = []; (function walk(n) { n.children.forEach(function (c) { if (c.tagName === 'OPTION') out.push(c); else if (c.tagName === 'OPTGROUP') walk(c); }); })(this); return out; } });
Object.defineProperty(Node.prototype, 'firstChild', { get: function () { return this.children[0] || null; } });
Object.defineProperty(Node.prototype, 'innerHTML', { get: function () { return this._html || ''; }, set: function (v) { this._html = v; this.children = []; if (/class="lbl"/.test(v)) { var l = new Node('span'); l.className = 'lbl'; this.children.push(l); } } });
Object.defineProperty(Node.prototype, 'textContent', { get: function () { return this._text || this._html || ''; }, set: function (v) { this._text = v; } });
Node.prototype.querySelector = function (sel) { var cls = sel.charAt(0) === '.' ? sel.slice(1) : null, q = this.children.slice(); while (q.length) { var n = q.shift(); if (cls ? n.classList.contains(cls) : n.tagName === sel.toUpperCase()) return n; q = q.concat(n.children); } return null; };
// Supports the '.ancestor tag[attr=value], ...' selectors the app uses
Node.prototype.querySelectorAll = function (sel) {
  var parts = sel.split(',').map(function (p) { return /^\s*\.([\w-]+)\s+(\w+)(?:\[(\w+)=([\w-]+)\])?\s*$/.exec(p); }), out = [], self = this;
  (function walk(n) { n.children.forEach(function (c) {
    if (parts.some(function (m) { if (!m || c.tagName !== m[2].toUpperCase() || (m[3] && c.attrs[m[3]] !== m[4])) return false; for (var p = c.parentNode; p && p !== self.parentNode; p = p.parentNode) if (p.classList && p.classList.contains(m[1])) return true; return false; })) out.push(c);
    walk(c); }); })(this);
  return out;
};
global.HTMLTextAreaElement = function () {};
Object.defineProperty(HTMLTextAreaElement.prototype, 'value', { configurable: true, get: function () { return this._v || ''; }, set: function (v) { this._v = String(v); } });
global.window = global;
global.document = { createElement: function (t) { return new Node(t); }, createTextNode: function (t) { var n = new Node('#text'); n._text = t; return n; }, body: new Node('body'), documentElement: new Node('html'), getElementById: function () { return null; }, addEventListener: function () {} };
global.location = { hash: '', href: 'https://x.test/' };
var LS = {}; global.localStorage = { getItem: function (k) { return k in LS ? LS[k] : null; }, setItem: function (k, v) { LS[k] = String(v); } };
var clip = null; Object.defineProperty(global.navigator, 'clipboard', { configurable: true, value: { writeText: function (t) { clip = t; return Promise.resolve(); } } });

/* ---- Load the real app ---- */
function load(p) { vm.runInThisContext(fs.readFileSync(path.join(ROOT, p), 'utf8'), { filename: p }); }
global.CryptoJS = require(path.join(ROOT, 'assets/js/vendor/crypto-js.min.js'));
['assets/js/core.js', 'assets/js/ui.js', 'assets/js/vendor/hashlib.js', 'assets/js/vendor/qrcode.min.js', 'assets/js/vendor/noble.min.js', 'assets/js/vendor/bcrypt.min.js'].forEach(load);
// bcryptjs looks for self.crypto, which Node lacks; the browser build finds window.crypto
dcodeIO.bcrypt.setRandomFallback(function (n) { return Array.from(require('crypto').randomBytes(n)); });
var toasts = [];
var toastAct = null; // the toast's action button (Undo), if any
CK.toast = function (m, t, o) { toasts.push((t || 'success') + ': ' + m); toastAct = o && o.fn; };
var mounts = {};
CK.registerTool = function (id, fn) { mounts[id] = fn; };
['hash', 'checksum', 'jwt', 'text', 'encode', 'fileview', 'metadata', 'cipher', 'keyx', 'markdown', 'qr', 'x509', 'kdf', 'passhash', 'totp', 'signature'].forEach(function (t) { load('assets/js/tools/' + t + '.js'); });

function all(n, out) { out = out || []; out.push(n); n.children.forEach(function (c) { all(c, out); }); return out; }
function mount(id) {
  var root = new Node('div'); mounts[id](root, { toast: CK.toast });
  var nodes = all(root);
  return {
    root: root,
    tas: nodes.filter(function (n) { return n.tagName === 'TEXTAREA'; }),
    field: function (label) { var f = nodes.filter(function (n) { return n.className === 'field' && n.children[0]._text === label; })[0]; return f && f.children[1]; },
    prim: function (label) { return nodes.filter(function (n) { return /^prim/.test(n.className) && n.textContent === label; })[0]; },
    byTitle: function (t) { return nodes.filter(function (n) { return n.title === t; })[0]; },
    byClass: function (c) { return all(root).filter(function (n) { return n.classList.contains(c); })[0]; }
  };
}
function set(el, v) { el.value = v; el.fire(el.tagName === 'SELECT' ? 'change' : 'input'); }
function last() { return toasts[toasts.length - 1] || ''; }
var hex = function (b) { return Buffer.from(b).toString('hex'); };

(async function () {
  /* Shared helpers (core.js) */
  ok(hex(CK.hexToBytes('de:ad be-ef')) === 'deadbeef', 'hex accepts : space - separators');
  ok(hex(CK.hexToBytes('0x41 0x42')) === '4142' && hex(CK.hexToBytes('\\x41\\x42')) === '4142', 'hex accepts 0x and \\x prefixes');
  ['hello', 'abc', '0g', '10x5'].forEach(function (s) { var t = false; try { CK.hexToBytes(s); } catch (e) { t = /Invalid hexadecimal/.test(e.message); } ok(t, 'hex rejects ' + JSON.stringify(s)); });
  var b64err = ''; try { CK.unb64('!!!!'); } catch (e) { b64err = e.message; }
  ok(b64err === 'Invalid Base64', 'unb64 rejects garbage with a clean message');
  ok(hex(CK.unb64('-_8')) === 'fbff', 'unb64 accepts Base64URL');
  ok(CK.b64uDec(CK.b64uEnc('ünï ✓ {"a":1}')) === 'ünï ✓ {"a":1}', 'share-link encoding round-trips Unicode');
  var sec = CK.randomSecret(200, 'utf8');
  ok(sec.length === 200 && /^[\x21-\x7e]+$/.test(sec), 'randomSecret: printable ASCII of the requested length');
  ok(/^[0-9a-f]{32}$/.test(CK.randomSecret(16, 'hex')), 'randomSecret hex: 16 bytes');
  // b % 94 without rejection makes the first 68 characters 1.5x as likely as the last 26
  var cnt = new Array(127).fill(0); CK.randomSecret(94000, 'utf8').split('').forEach(function (ch) { cnt[ch.charCodeAt(0)]++; });
  var lo = cnt.slice(33, 101).reduce(function (a, b) { return a + b; }) / 68, hi = cnt.slice(101, 127).reduce(function (a, b) { return a + b; }) / 26;
  ok(lo / hi < 1.1, 'randomSecret: characters are evenly distributed (ratio ' + (lo / hi).toFixed(2) + ')');

  ok(CK.b64u([251, 255, 255]) === '-___' && hex(CK.textBytes('6869', 'hex')) === '6869' && hex(CK.textBytes('aGk=', 'base64')) === '6869' && hex(CK.textBytes('hi', 'utf8')) === '6869', 'b64u and textBytes formats');
  ok(CK.detectFmt('deadbeef') === 'hex' && CK.detectFmt('aGVsbG8=') === 'base64' && CK.detectFmt('hello!') === 'utf8' && CK.fmtByteLen('aGVsbG8=', 'base64') === 5, 'detectFmt and fmtByteLen');
  ok(CK.ipStr(0xC0A80001) === '192.168.0.1' && [0, 0, 0, 0, 0].every(function () { var r = CK.randInt(7); return r >= 0 && r < 7 && r === Math.floor(r); }), 'ipStr and randInt');

  /* Symmetric Ciphers: modes built on AES, against published vectors */
  var AM = CK.aesModes, hb = function (v) { return Uint8Array.from(Buffer.from(v, 'hex')); }, seq = function (a, b) { var o = []; for (var i = a; i <= b; i++) o.push(i); return Uint8Array.from(o); };
  ok(hex(AM.ccmEnc(hb('c0c1c2c3c4c5c6c7c8c9cacbcccdcecf'), hb('00000003020100a0a1a2a3a4a5'), seq(8, 30), seq(0, 7), 8)) === '588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0', 'aes-ccm: RFC 3610 packet vector 1');
  ok(hex(AM.eaxEnc(hb('91945d3f4dcbee0bf45ef52255f095a4'), hb('becaf043b0a23d843194ba972c66debd'), hb('f7fb'), hb('fa3bfd4806eb53fa'))) === '19dd5c4c9331049d0bdab0277408f67967e5', 'aes-eax: published test vector');
  ok(hex(AM.ocb(seq(0, 15), hb('bbaa99887766554433221107'), seq(0, 23), seq(0, 23))) === '1ca2207308c87c010756104d8840ce1952f09673a448a122c92c62241051f57356d7f3c90bb0e07f', 'aes-ocb3: RFC 7253 sample');
  ok(hex(AM.xts(hb('fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0'), hb('9a78563412' + '00'.repeat(11)), seq(0, 16))) === '6c1625db4671522d3d7599601de7ca09ed', 'aes-xts: IEEE 1619 vector 15 (ciphertext stealing)');
  var ccmErr = ''; try { AM.ccmEnc(new Uint8Array(16), new Uint8Array(13), new Uint8Array(65536), new Uint8Array(0)); } catch (e) { ccmErr = e.message; }
  ok(/too long for a 13-byte CCM nonce/.test(ccmErr) && AM.ccmEnc(new Uint8Array(16), new Uint8Array(12), new Uint8Array(65536), new Uint8Array(0)).length === 65552, 'aes-ccm: refuses messages its length field cannot hold');

  /* Symmetric Ciphers tool: NIST GCM vector, every algorithm round-trips, tampering is caught, keys stay out of links */
  var Y = mount('cipher'), yin = Y.tas[0], yout = Y.tas[1];
  var ykey = Y.field('Key'), ynonce = Y.field('Initialization Vector');
  set(Y.field('Algorithm'), 'aes-gcm'); set(ykey.children[0], '00'.repeat(16)); set(ynonce.children[0], '00'.repeat(12));
  set(Y.field('Input format'), 'hex'); set(Y.field('Output format'), 'hex'); set(yin, '00'.repeat(16)); Y.prim('Encrypt').fire('click');
  ok(yout.value === '0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf', 'cipher: AES-GCM NIST test case 2');
  Y.byTitle('Verify').fire('click');
  ok(/^success: Match/.test(last()), 'cipher: Verify confirms an input/output pair');
  set(Y.field('Input format'), 'utf8'); set(Y.field('Output format'), 'base64');
  var PT = 'Twenty-four bytes here!!', bad = [];
  Y.field('Algorithm').options.map(function (o) { return o.value; }).forEach(function (id) {
    set(Y.field('Algorithm'), id); ykey.children[2].fire('click'); set(ynonce.children[0], '');
    set(yin, PT); yout.value = ''; Y.prim('Encrypt').fire('click');
    var ct = yout.value; set(yin, ct); yout.value = ''; Y.prim('Decrypt').fire('click');
    if (!ct || ct === PT || yout.value !== PT) bad.push(id + ' (' + last() + ')');
  });
  ok(bad.length === 0 && Y.field('Algorithm').options.length === 25, 'cipher: all 25 algorithms encrypt and decrypt back' + (bad.length ? ': ' + bad.join(', ') : ''));
  set(Y.field('Algorithm'), 'aes-ocb'); ykey.children[2].fire('click'); set(yin, PT); Y.prim('Encrypt').fire('click');
  var tam = CK.unb64(yout.value); tam[0] ^= 1; set(yin, CK.b64(tam)); Y.prim('Decrypt').fire('click');
  ok(/Authentication failed/.test(last()), 'cipher: a changed ciphertext is rejected');
  clip = null; Y.byTitle('Share').fire('click'); await sleep(10);
  var ylink = JSON.parse(CK.b64uDec(/s=([\w-]+)/.exec(clip || '')[1]));
  ok(ylink.a === 'aes-ocb' && ylink.k && ylink.n && ylink.in, 'cipher: share link carries the whole state, key included');
  set(Y.field('Algorithm'), 'rabbit'); ykey.children[2].fire('click'); set(ynonce.children[0], '01020304'); set(yin, PT); Y.prim('Encrypt').fire('click');
  ok(/takes no initialization vector or an 8-byte one/.test(last()), 'cipher: Rabbit rejects a 4-byte IV');

  /* Key Exchange: RFC 7748 vectors, ECDH and MODP DH against Node, KEM round trips */
  var KX = function () { var t = mount('keyx'); return { t: t, priv: t.field('Private key').children[0], pub: t.field('Public key').children[0], gen: t.byTitle('Generate keypair') }; };
  var kxRun = async function (k, label) { k.t.tas[1].value = ''; toasts.length = 0; k.t.prim(label).fire('click'); await until(function () { return k.t.tas[1].value || /error/.test(last()); }, 20000); return k.t.tas[1].value; };
  var A = KX();
  set(A.priv, '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
  ok(A.pub.value === '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a', 'x25519: public key derived from the private key (RFC 7748)');
  set(A.t.tas[0], 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
  ok(await kxRun(A, 'Derive') === '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742', 'x25519: RFC 7748 shared secret');
  toasts.length = 0; A.t.byTitle('Verify').fire('click'); await until(function () { return toasts.length; });
  ok(/^success: Match/.test(last()), 'key exchange: Verify recomputes the shared secret');
  set(A.t.field('Algorithm'), 'x448'); set(A.priv, '9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b');
  set(A.t.tas[0], '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609');
  ok(await kxRun(A, 'Derive') === '07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d', 'x448: RFC 7748 shared secret');
  for (var cv of [['p256', 'prime256v1'], ['secp256k1', 'secp256k1']]) {
    set(A.t.field('Algorithm'), cv[0]); A.priv.value = ''; A.pub.value = ''; A.gen.fire('click'); await until(function () { return A.pub.value; });
    var nodeEc = nc.createECDH(cv[1]); nodeEc.generateKeys(); set(A.t.tas[0], nodeEc.getPublicKey('hex'));
    ok(await kxRun(A, 'Derive') === nodeEc.computeSecret(Buffer.from(A.pub.value, 'hex')).toString('hex'), 'ecdh ' + cv[0] + ': same secret as Node');
  }
  set(A.t.field('Algorithm'), 'modp2048'); A.priv.value = ''; A.pub.value = ''; A.gen.fire('click'); await until(function () { return A.pub.value; }, 20000);
  var nodeDh = nc.getDiffieHellman('modp14'); nodeDh.generateKeys(); set(A.t.tas[0], nodeDh.getPublicKey('hex'));
  ok(await kxRun(A, 'Derive') === nodeDh.computeSecret(Buffer.from(A.pub.value, 'hex')).toString('hex').padStart(512, '0'), 'dh modp2048 (group 14): same prime and secret as Node');
  var B = KX();
  for (var fg of ['ffdhe2048', 'mlkem768', 'xwing']) {
    set(A.t.field('Algorithm'), fg); set(B.t.field('Algorithm'), fg);
    A.priv.value = ''; B.priv.value = ''; A.pub.value = ''; B.pub.value = ''; A.gen.fire('click'); B.gen.fire('click');
    await until(function () { return A.pub.value && B.pub.value; }, 20000);
    if (fg === 'ffdhe2048') {
      set(A.t.tas[0], B.pub.value); set(B.t.tas[0], A.pub.value);
      var sa = await kxRun(A, 'Derive'), sb = await kxRun(B, 'Derive');
      ok(sa.length === 512 && sa === sb, 'dh ffdhe2048: both sides derive the same 256-byte secret');
    } else {
      set(A.t.tas[0], B.pub.value); var enc = await kxRun(A, 'Encapsulate');
      var parts = /Ciphertext[^\n]*\n(\S+)\n\nShared secret:\n(\S+)/.exec(enc) || [];
      set(B.t.tas[0], parts[1] || ''); var dec = await kxRun(B, 'Decapsulate');
      ok(parts[2] && parts[2].length === 64 && dec === parts[2], fg + ': decapsulating the ciphertext gives the sender\'s secret');
    }
  }

  /* Encoder: Base64URL and JWT go through the shared helpers */
  var E = mount('encode'), U = 'hüllö ✓ ??>';
  set(E.field('Bases'), 'base64url'); set(E.tas[0], U); E.prim('Encode').fire('click');
  ok(E.tas[1].value === CK.b64uEnc(U) && !/[+/=]/.test(E.tas[1].value), 'encode: Base64URL has no + / =');
  set(E.tas[0], E.tas[1].value); E.prim('Decode').fire('click');
  ok(E.tas[1].value === U, 'encode: Base64URL round-trips Unicode');
  set(E.field('Web'), 'jwt'); set(E.tas[0], '{"name":"Jürgen"}'); E.prim('Encode').fire('click');
  set(E.tas[0], E.tas[1].value); E.prim('Decode').fire('click');
  ok(/"name": "Jürgen"/.test(E.tas[1].value) && /"alg": "none"/.test(E.tas[1].value), 'encode: JWT decode reads UTF-8 payloads');

  /* Every text field: no spell / grammar marks, autocorrect or autofill */
  var tf = mount('hash'), tfa = [tf.tas[0], tf.field('Key').children[0]].map(function (n) { return n.attrs; });
  ok(tfa.every(function (a) { return a.spellcheck === 'false' && a.autocomplete === 'off' && a.autocorrect === 'off' && a.autocapitalize === 'off' && a['data-gramm'] === 'false'; }), 'fields: spell check, grammar, autocorrect and autofill are off');

  /* Changing a key's format rewrites its value in the new format */
  var LF = mount('hash'), lfKey = LF.field('Key').children[0], lfFmt = LF.field('Key').children[1];
  set(lfKey, 'hi'); set(lfFmt, 'hex'); var lfHex = lfKey.value; set(lfFmt, 'base64'); var lfB64 = lfKey.value; set(lfFmt, 'utf8');
  ok(lfHex === '6869' && lfB64 === 'aGk=' && lfKey.value === 'hi', 'key format: UTF-8 -> hex -> Base64 -> UTF-8 keeps the same bytes');
  set(lfFmt, 'hex'); set(lfKey, 'ff'); set(lfFmt, 'utf8');
  ok(lfFmt.value === 'hex' && lfKey.value === 'ff', 'key format: bytes that are not UTF-8 keep their format');

  /* Format button: JSON, XML and HTML pretty-printed in place */
  var FT = CK.ui.formatText;
  ok(FT('{"a":[1]}').text === '{\n  "a": [\n    1\n  ]\n}', 'format: JSON indented');
  ok(FT('<r><i><n>A</n><e/></i></r>').text === '<r>\n  <i>\n    <n>A</n>\n    <e/>\n  </i>\n</r>' && FT('<r/>').kind === 'XML', 'format: XML nested, short and empty elements on one line');
  ok(FT('<div><br><img src=a><script>if(a<b){}</script></div>').text === '<div>\n  <br>\n  <img src=a>\n  <script>if(a<b){}</script>\n</div>', 'format: HTML void tags and script contents kept');
  var fe = ''; try { FT('{bad'); } catch (e) { fe = e.message; } ok(/^Invalid JSON/.test(fe), 'format: invalid JSON is reported');
  var FP = mount('hash'); set(FP.tas[0], '{"x":1}'); FP.byTitle('Format').fire('click');
  ok(FP.tas[0].value === '{\n  "x": 1\n}' && /Formatted as JSON/.test(last()), 'format: the panel button rewrites the panel text');
  /* Hash: invalid hex is an error, not a hash of nothing */
  var H = mount('hash');
  set(H.field('Input format'), 'hex'); set(H.tas[0], 'hello');
  H.prim('Hash').fire('click'); await sleep(50);
  ok(/error: Invalid hexadecimal/.test(last()) && H.tas[1].value === '', 'hash: hex "hello" is rejected');
  set(H.tas[0], '68 65 6c 6c 6f'); H.prim('Hash').fire('click');
  await until(function () { return H.tas[1].value; });
  ok(H.tas[1].value === nc.createHash('sha256').update('hello').digest('hex'), 'hash: valid hex hashes the right bytes');
  /* New hashes: published test vectors, through the Hash tool's own pickers */
  var hashOf = async function (group, id, input, fmt) {
    set(H.field(group), id); set(H.field('Input format'), fmt || 'utf8'); set(H.tas[0], input); H.tas[1].value = '';
    H.prim('Hash').fire('click'); await until(function () { return H.tas[1].value; }); return H.tas[1].value;
  };
  ok(await hashOf('SHA-2', 'sha224', 'abc') === '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7', 'hash: SHA-224');
  ok(await hashOf('SHA-2', 'sha512-256', 'abc') === '53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23', 'hash: SHA-512/256');
  ok(await hashOf('BLAKE', 'blake2b', 'abc') === 'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923', 'hash: BLAKE2b-512 (RFC 7693)');
  ok(await hashOf('BLAKE', 'blake3', 'abc') === '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85', 'hash: BLAKE3');
  ok(await hashOf('Checksum', 'murmur3', 'hello') === '248bfa47', 'hash: MurmurHash3');
  ok(await hashOf('SHA-3', 'sha3-256', 'abc') === '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532' &&
    await hashOf('SHA-3', 'keccak-256', 'abc') === '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45', 'hash: SHA3-256 and Keccak-256 (FIPS 202 / Keccak vectors)');
  /* HMAC is built by hand from each hash's block size: compare with Node for every family */
  var hmCb = all(H.root).filter(function (n) { return n.attrs.type === 'checkbox'; })[0], hmKey = H.field('Key').children[0], hmBad = [];
  hmCb.checked = true; hmCb.fire('change'); set(hmKey, 'k'.repeat(200));
  for (var hc of [['Legacy', 'md5', 'md5'], ['Legacy', 'ripemd160', 'ripemd160'], ['SHA-2', 'sha224', 'sha224'], ['SHA-2', 'sha384', 'sha384'], ['SHA-2', 'sha512-224', 'sha512-224'],
    ['SHA-2', 'sha512-256', 'sha512-256'], ['SHA-3', 'sha3-224', 'sha3-224'], ['SHA-3', 'sha3-512', 'sha3-512'], ['BLAKE', 'blake2b', 'blake2b512'], ['BLAKE', 'blake2s', 'blake2s256']]) {
    if (await hashOf(hc[0], hc[1], 'hmac message') !== nc.createHmac(hc[2], 'k'.repeat(200)).update('hmac message').digest('hex')) hmBad.push(hc[1]);
  }
  ok(hmBad.length === 0, 'hash: HMAC matches Node for 10 algorithms (long key)' + (hmBad.length ? ': ' + hmBad.join(', ') : ''));
  set(hmKey, ''); hmCb.checked = false; hmCb.fire('change');
  ok(hex(Noble.shake128(new Uint8Array(0), { dkLen: 32 })) === '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26' &&
    hex(Noble.blake256(new Uint8Array(0))) === '716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a', 'hash: SHAKE128 and BLAKE-256 of empty input');
  set(H.field('Checksum'), 'siphash');
  var keyIn = H.field('Key').children[0], keyFmtSel = H.field('Key').children[1];
  ok(keyIn.placeholder === '16-byte key', 'hash: SipHash shows its key field');
  set(keyFmtSel, 'hex');
  set(keyIn, '000102030405060708090a0b0c0d0e0f');
  ok(await hashOf('Checksum', 'siphash', '000102030405060708090a0b0c0d0e', 'hex') === 'a129ca6149be45e5', 'hash: SipHash-2-4 with its 16-byte key (reference vector)');
  set(keyIn, ''); set(keyFmtSel, 'utf8'); set(H.field('Input format'), 'utf8');
  [['adler32', 'Wikipedia', '11e60398'], ['crc64', '123456789', '995dc9bbdf1939fa'], ['fnv1_32', 'a', '050c5d7e'], ['fnv1a_32', 'a', 'e40c292c'],
    ['fnv1_64', 'a', 'af63bd4c8601b7be'], ['fnv1a_64', 'a', 'af63dc4c8601ec8c'], ['oaat', 'a', 'ca2e9442'], ['xxh32', 'abc', '32d153ff'],
    ['xxh64', 'abc', '44bc2cf5ad770999'], ['xxh64', 'The quick brown fox jumps over the lazy dog', '0b242d361fda71bc']].forEach(function (v) {
    ok(HashLib[v[0]](new TextEncoder().encode(v[1])) === v[2], 'checksum vector: ' + v[0] + '("' + v[1].slice(0, 12) + '")');
  });

  /* File Checksum: one algorithm at a time; Verify checks the output panel against it */
  var C = mount('checksum'), out = C.tas[0], picker = all(C.root).filter(function (n) { return n.attrs.type === 'file'; })[0];
  var h = function (a) { return nc.createHash(a).update('hello').digest('hex'); };
  picker.files = [new File(['hello'], 'hello.txt')]; picker.fire('change');
  await until(function () { return out.value; });
  ok(out.value === h('sha256'), 'checksum: SHA-256 of the file by default');
  set(C.field('Output format'), 'HEX');
  ok(out.value === h('sha256').toUpperCase(), 'checksum: format change rewrites its own output');
  set(out, h('md5')); C.byTitle('Verify').fire('click'); await sleep(50);
  ok(/No match: SHA-256 is 32 bytes, this is 16 bytes \(that length is MD5\)/.test(last()), 'checksum: wrong-length value names the algorithm it fits');
  set(C.field('Legacy'), 'md5'); await sleep(50);
  ok(/Match: MD5 of hello\.txt/.test(last()) && out.value === h('md5'), 'checksum: switching algorithm verifies a pasted value instead of overwriting it');
  set(out, h('md5').toUpperCase() + '  hello.txt'); C.byTitle('Verify').fire('click'); await sleep(50);
  ok(/Match: MD5/.test(last()), 'checksum: sha256sum-style "HASH  filename" line verifies');
  set(out, ''); set(C.field('Legacy'), 'sha1'); await until(function () { return out.value; });
  ok(out.value === h('sha1').toUpperCase(), 'checksum: empty output is filled for the newly selected algorithm');

  /* JWT alg "none": unsigned token, no secret needed */
  var J = mount('jwt'), algoSel = J.field('Algorithm');
  set(algoSel, 'none');
  ok(J.field('Secret').parentNode.style.display === 'none', 'jwt none: secret field hidden');
  set(J.tas[0], '{"sub":"x"}'); J.prim('Sign').fire('click'); await sleep(50);
  var tok = J.tas[1].value, parts = tok.split('.');
  ok(parts.length === 3 && parts[2] === '' && JSON.parse(Buffer.from(parts[0], 'base64url')).alg === 'none' && JSON.parse(Buffer.from(parts[1], 'base64url')).sub === 'x', 'jwt none: signs to header.payload. without a secret');
  set(algoSel, 'HS256'); set(J.tas[0], tok); J.prim('Decode').fire('click');
  ok(algoSel.value === 'none', 'jwt none: decoding an alg-none token selects none');
  J.byTitle('Verify').fire('click'); await sleep(50);
  ok(/Token is unsigned \(alg none\)/.test(last()), 'jwt none: Verify reports the token as unsigned');

  /* JWT Swap: decoded output comes back as signable { header, payload } JSON */
  var JIO = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  var J2 = mount('jwt');
  set(J2.tas[0], JIO); J2.prim('Decode').fire('click');
  J2.byTitle('Swap').fire('click');
  var doc = null; try { doc = JSON.parse(J2.tas[0].value); } catch (e) { }
  ok(doc && doc.header.alg === 'HS256' && doc.payload.name === 'John Doe' && J2.tas[1].value === '', 'jwt swap: decoded view becomes { header, payload } JSON, output cleared');
  set(J2.field('Secret').children[0], 'your-256-bit-secret'); J2.prim('Sign').fire('click');
  await until(function () { return J2.tas[1].value; });
  ok(J2.tas[1].value === JIO, 'jwt swap: the swapped JSON re-signs to the original jwt.io token');
  J2.byTitle('Swap').fire('click');
  ok(J2.tas[0].value === JIO && J2.tas[1].value === '', 'jwt swap: a token in the output moves as-is');

  /* JWT ES256 / ES384 / EdDSA, cross-checked with Node's crypto */
  var J3 = mount('jwt'), sel3 = J3.field('Algorithm'), pubIn = J3.field('Public key').children[0], privIn = J3.field('Private key').children[0];
  function jwtParts(t) { var p = t.split('.'); return { h: JSON.parse(Buffer.from(p[0], 'base64url')), si: p[0] + '.' + p[1], sig: Buffer.from(p[2], 'base64url') }; }
  var ec = nc.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  set(sel3, 'ES256'); set(privIn, ec.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  set(J3.tas[0], '{"sub":"es"}'); J3.prim('Sign').fire('click'); await until(function () { return J3.tas[1].value; });
  var e1 = jwtParts(J3.tas[1].value);
  ok(e1.h.alg === 'ES256' && e1.sig.length === 64 && nc.verify('sha256', Buffer.from(e1.si), { key: ec.publicKey, dsaEncoding: 'ieee-p1363' }, e1.sig), 'jwt ES256: tool signs, Node verifies (64-byte raw r||s)');
  var ed = nc.generateKeyPairSync('ed25519');
  J3.tas[1].value = ''; set(sel3, 'EdDSA'); set(privIn, JSON.stringify(ed.privateKey.export({ format: 'jwk' })));
  set(J3.tas[0], '{"sub":"ed"}'); J3.prim('Sign').fire('click'); await until(function () { return J3.tas[1].value; });
  var e2 = jwtParts(J3.tas[1].value);
  ok(e2.h.alg === 'EdDSA' && nc.verify(null, Buffer.from(e2.si), ed.publicKey, e2.sig), 'jwt EdDSA: signs with a JWK private key, Node verifies');
  var ec384 = nc.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  var si384 = Buffer.from('{"alg":"ES384","typ":"JWT"}').toString('base64url') + '.' + Buffer.from('{"sub":"node"}').toString('base64url');
  var nodeTok = si384 + '.' + nc.sign('sha384', Buffer.from(si384), { key: ec384.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  set(sel3, 'HS256'); set(J3.tas[0], nodeTok); J3.prim('Decode').fire('click');
  ok(sel3.value === 'ES384', 'jwt ES384: decoding selects ES384');
  set(pubIn, ec384.publicKey.export({ type: 'spki', format: 'pem' })); J3.byTitle('Verify').fire('click'); await sleep(150);
  ok(/Signature valid \(ES384\)/.test(last()), 'jwt ES384: Node-signed token verifies in the tool');

  /* Settings are remembered per tool; text fields (keys, inputs) never are */
  var cbOf = function (r) { return all(r).filter(function (n) { return n.attrs.type === 'checkbox'; })[0]; };
  var S1 = mount('hash'); CK.rememberSettings('hash', S1.root);
  set(S1.field('SHA-2'), 'sha512'); set(S1.field('Output format'), 'base64');
  var hm = cbOf(S1.root); hm.checked = true; hm.fire('change');
  set(S1.field('Key').children[0], 'topsecret');
  S1.root.dispatchEvent(new Event('change', { bubbles: true })); await sleep(350);
  var saved = LS['ck.cfg.hash'] || '';
  ok(saved.indexOf('sha512') >= 0 && saved.indexOf('topsecret') < 0, 'settings: saved, but never the HMAC key text');
  var S2 = mount('hash'); CK.rememberSettings('hash', S2.root);
  ok(S2.field('SHA-2').value === 'sha512' && S2.field('Output format').value === 'base64' && cbOf(S2.root).checked && S2.field('Key').children[0].value === '', 'settings: restored on the next visit, key field stays empty');
  location.hash = '#tool=hash&s=abc';
  var S3 = mount('hash'); CK.rememberSettings('hash', S3.root);
  ok(S3.field('SHA-2').value === 'sha256', 'settings: a share link takes precedence over saved settings');
  location.hash = '';

  /* Share links carry everything; a secret in them brings a warning */
  var shared = function () { return JSON.parse(CK.b64uDec(clip.split('&s=')[1])); };
  var pageToast = function () { var t = all(document.body).filter(function (n) { return String(n.className).indexOf('toast ') === 0; })[0]; return t ? t.className.split(' ')[1] + ': ' + all(t).filter(function (n) { return n.className === 'toast-msg'; })[0].textContent : ''; };
  clip = null; toasts.length = 0; CK.share('cipher', { k: 'mykey', a: 'aes-gcm' }, { k: 'key' }); await sleep(20);
  ok(clip && shared().k === 'mykey' && shared().a === 'aes-gcm' && /^warn: Link copied with your key/.test(pageToast()), 'share: secret included, with a warning');
  clip = null; CK.share('cidr', { in: '10.0.0.0/8' }); await sleep(20);
  ok(shared().in === '10.0.0.0/8', 'share: links without secrets copy as they are');

  /* Text Cleaner: Clean */
  var X = mount('text'), xin = X.tas[0], xout = X.tas[1], ch = String.fromCharCode;
  var swOf = function (r, label) { return all(r).filter(function (n) { return n.className === 'switch' && n.children[2] && n.children[2].textContent === label; })[0].children[0]; };
  var tick = function (label, on) { var cb = swOf(X.root, label); cb.checked = on; cb.fire('change'); };
  tick('Remove blank lines', true); tick('Remove duplicate lines', true); tick('Strip HTML tags', true); tick('Plain ASCII punctuation', true);
  set(xin, '  Hello' + ch(0x200B) + '   world  \n\nHello world\n' + ch(0x202E) + 'doc\n<b>Bold</b> &amp; ' + ch(0x201C) + 'quoted' + ch(0x201D) + ' ' + ch(0x2014) + ' done' + ch(0x2026) + '\n');
  ok(xout.value === 'Hello world\ndoc\nBold & "quoted" - done...', 'text clean: invisible chars, spaces, blank + duplicate lines, HTML, punctuation');
  ok(/1 duplicate removed, 2 invisible characters removed/.test(X.root.querySelector('.sel-desc').textContent), 'text clean: reports duplicates and invisible characters removed');
  set(X.field('Case'), 'snake'); set(xin, 'Hello World fooBar');
  ok(xout.value === 'hello_world_foo_bar', 'text clean: snake_case splits words and camelCase humps');
  set(X.field('Case'), 'camel'); set(xin, 'hello world-api');
  ok(xout.value === 'helloWorldApi', 'text clean: camelCase');
  set(X.field('Case'), 'none');

  /* Text Cleaner: Extract */
  var h64 = 'a'.repeat(10) + '0123456789abcdef'.repeat(3) + 'abcdef', h32 = '0123456789abcdef'.repeat(2);
  var log = 'user a.b@example.com from 10.0.0.5 (see https://example.com/path?q=1). Version 1.2.3.4.5 at 10:30:00 mac 00:1a:2b:3c:4d:5e ' +
    'v6 2001:db8::1 and fe80::1ff:fe23:4567:890a id 123e4567-e89b-12d3-a456-426614174000 tok eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc ' +
    'sha ' + h64 + ' md5 ' + h32 + ' again 10.0.0.5 msg aGVsbG8gd29ybGQ= word Authentication2 hex 0x48656c6c6f20776f726c64 ts 1700000000' +
    ' path random/maxObserveMousemove sp 48 69 20 74 68 65 72 65 esc \\x48\\x69\\x21\\x21 col 4f:4b:21:21';
  set(X.field('Mode'), 'extract'); set(xin, log);
  var find = function (t) { set(X.field('Find'), t); return xout.value; };
  ok(find('emails') === 'a.b@example.com', 'text extract: email');
  ok(find('urls') === 'https://example.com/path?q=1', 'text extract: URL without trailing ").');
  ok(find('domains') === 'example.com', 'text extract: domains from URLs and emails, de-duplicated');
  ok(find('ipv4') === '10.0.0.5', 'text extract: IPv4 (unique), version string 1.2.3.4.5 ignored');
  ok(find('ipv6') === '2001:db8::1\nfe80::1ff:fe23:4567:890a', 'text extract: IPv6, not a time or a MAC address');
  ok(find('uuids') === '123e4567-e89b-12d3-a456-426614174000' && /^eyJ/.test(find('jwts')), 'text extract: UUID and JWT');
  ok(find('hashes') === 'SHA-256  ' + h64 + '\nMD5  ' + h32, 'text extract: hashes labelled by length');
  ok(find('base64') === 'aGVsbG8gd29ybGQ=  ->  hello world', 'text extract: Base64 decoded; JWT, URL, hashes and short words skipped');
  ok(find('hex') === '0x48656c6c6f20776f726c64  ->  Hello world\n48 69 20 74 68 65 72 65  ->  Hi there\n\\x48\\x69\\x21\\x21  ->  Hi!!\n4f:4b:21:21  ->  OK!!',
    'text extract: hex plain, spaced, \\x and colon, decoded; hashes, UUID, MAC, IPv6, time and plain numbers skipped');
  tick('Show counts', true);
  ok(find('ipv4') === '   2x  10.0.0.5', 'text extract: counts');
  tick('Show counts', false);

  /* Text Cleaner: Redact */
  var secretText = 'mail bob@corp.com from 192.168.1.10 key AKIAIOSFODNN7EXAMPLE gh ghp_' + 'A1b2C3d4E5'.repeat(4) +
    ' card 4111 1111 1111 1111 not 1234 5678 9012 3456 auth: Bearer abcdefghijklmnop1234 url https://admin:hunter2@host.example/x\n' +
    '-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----';
  set(X.field('Mode'), 'redact'); set(xin, secretText);
  var red = xout.value;
  ok(['[EMAIL]', '[IP]', '[AWS KEY]', '[GITHUB TOKEN]', '[CARD]', 'Bearer [TOKEN]', 'admin:[PASSWORD]@host', '[PRIVATE KEY]'].every(function (t) { return red.indexOf(t) >= 0; }) &&
    !/bob@|192\.168|AKIA|ghp_|4111|hunter2|MIIabc/.test(red), 'text redact: every category hidden');
  ok(red.indexOf('1234 5678 9012 3456') >= 0, 'text redact: a number failing the Luhn check is kept');
  ok(/Hid .*1 card number.*1 email.*1 IP address/.test(X.root.querySelector('.sel-desc').textContent), 'text redact: summary of what was hidden');
  clip = null; X.byTitle('Share').fire('click'); await sleep(20);
  ok(clip && shared().in && shared().m === 'redact' && /^warn: Link copied with your text/.test(pageToast()), 'text share: text included, with a warning');

  /* Markdown: alt text cannot break out of its attribute */
  var M = mount('markdown');
  set(M.tas[0], '![x" onerror="alert(1)](a.png) and `code`');
  var html = M.byClass('md-preview').innerHTML;
  ok(html.indexOf('" onerror="') < 0 && html.indexOf('alt="x&quot; onerror=&quot;alert(1)"') > 0, 'markdown: quote in alt text is escaped');
  ok(html.indexOf('<code>code</code>') > 0, 'markdown: code spans still render');

  /* QR: colours cannot inject markup */
  var Q = mount('qr');
  set(Q.tas[0], 'hi'); set(Q.field('Foreground'), '"/><image href="x" onerror="alert(1)"/>');
  var svg = Q.byClass('qr-box').innerHTML;
  ok(svg.indexOf('onerror') < 0 && svg.indexOf('fill="#000000"') > 0, 'qr: unsafe colour falls back to the default');

  /* X.509: a length pointing past the data is an error (unchecked, a 4 GB claim loops for minutes) */
  var X = mount('x509');
  set(X.tas[0], '-----BEGIN CERTIFICATE-----\nMIQAEAAA\n-----END CERTIFICATE-----'); // SEQUENCE claiming 1 MB, 0 bytes present
  X.prim('Decode').fire('click');
  ok(/Parse failed: Truncated or invalid certificate/.test(last()), 'x509: length past the end of the data is rejected');

  /* AES: short IV and bad key length are errors; a valid key/IV matches standard AES */
  /* AES classic modes: checks, and every mode against Node */
  var A = mount('cipher'), keyIn = A.field('Key').children[0], ivIn = A.field('Initialization Vector').children[0];
  set(A.field('Algorithm'), 'aes-cbc'); set(A.field('Key').children[1], 'utf8'); set(A.field('Initialization Vector').children[1], 'utf8');
  set(keyIn, '0123456789abcdef0123456789abcdef'); set(ivIn, '1234'); set(A.tas[0], 'hello world');
  A.prim('Encrypt').fire('click');
  ok(/needs a 16-byte initialization vector \(got 4\)/.test(last()), 'aes-cbc: 4-byte initialization vector rejected');
  set(ivIn, 'abcdefghijklmnop'); var aesBad = [];
  for (var am of [['aes-cbc', 'aes-256-cbc'], ['aes-ecb', 'aes-256-ecb'], ['aes-cfb', 'aes-256-cfb'], ['aes-ofb', 'aes-256-ofb'], ['aes-ctr', 'aes-256-ctr']]) {
    set(A.field('Algorithm'), am[0]); set(A.tas[0], 'hello world'); A.tas[1].value = ''; A.prim('Encrypt').fire('click');
    var nci = nc.createCipheriv(am[1], Buffer.from('0123456789abcdef0123456789abcdef'), am[0] === 'aes-ecb' ? null : Buffer.from('abcdefghijklmnop'));
    if (A.tas[1].value !== Buffer.concat([nci.update('hello world'), nci.final()]).toString('base64')) aesBad.push(am[0]);
  }
  ok(aesBad.length === 0, 'aes: CBC, ECB, CFB, OFB and CTR match Node (stream modes unpadded)' + (aesBad.length ? ': ' + aesBad.join(', ') : ''));
  set(A.field('Algorithm'), 'aes-cbc'); set(keyIn, 'secret'); set(A.tas[0], 'AAAA'); A.prim('Decrypt').fire('click');
  ok(/needs a 16 \/ 24 \/ 32-byte key \(got 6 bytes\)/.test(last()), 'aes: decrypt checks key length too');

  /* Password Hashing (bcrypt here; Argon2's WASM loader needs a browser): hash, verify, detect */
  var PH = mount('passhash'), phIn = PH.tas[0], phOut = PH.tas[1];
  set(PH.field('Algorithm'), 'bcrypt'); set(PH.field('Cost factor').children[5], '4'); set(phIn, 'correct horse');
  PH.prim('Hash').fire('click'); await until(function () { return phOut.value; }, 10000);
  ok(/^\$2[ab]\$04\$[./A-Za-z0-9]{53}$/.test(phOut.value), 'passhash: bcrypt cost 4 hash');
  toasts.length = 0; PH.byTitle('Verify').fire('click'); await until(function () { return toasts.length; }, 10000);
  ok(/^success: Match/.test(last()), 'passhash: bcrypt verifies the right password');
  set(phIn, 'wrong horse'); toasts.length = 0; PH.byTitle('Verify').fire('click'); await until(function () { return toasts.length; }, 10000);
  ok(/^error: No match/.test(last()), 'passhash: bcrypt rejects a wrong password');
  set(PH.field('Algorithm'), 'argon2id'); PH.byTitle('Detect').fire('click');
  ok(PH.field('Algorithm').value === 'bcrypt' && /cost 4/.test(last()), 'passhash: Detect picks bcrypt and its cost from the hash');
  phOut.value = '$argon2i$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc'; PH.byTitle('Detect').fire('click');
  ok(PH.field('Algorithm').value === 'argon2i' && String(PH.field('Memory cost').children[4].value) === '65536', 'passhash: Detect picks the Argon2 variant and its settings');

  /* scrypt: RFC 7914 test vector 2 */
  var K = mount('kdf');
  set(K.field('Algorithm'), 'scrypt'); set(K.field('Cost (N)'), '10'); set(K.field('Block (r)'), '8'); set(K.field('Parallel (p)'), '16');
  set(K.field('Salt').children[0], ''); set(K.field('Salt').children[1], 'utf8'); set(K.field('Salt').children[0], 'NaCl');
  var len = all(K.root).filter(function (n) { return n.tagName === 'INPUT' && n.attrs.max === '1024'; })[0]; set(len, '64');
  set(K.tas[0], 'password'); K.prim('Derive').fire('click');
  await until(function () { return K.tas[1].value; }, 20000);
  ok(K.tas[1].value === 'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640', 'scrypt: RFC 7914 vector');
  /* HKDF: RFC 5869 test case 3 (SHA-256, no salt, no info) */
  set(K.field('Algorithm'), 'hkdf'); set(K.field('Hash'), 'SHA-256'); set(K.field('Salt').children[0], ''); set(K.field('Info (UTF-8)'), ''); set(len, '42');
  set(K.tas[0], String.fromCharCode(11).repeat(22)); K.tas[1].value = ''; K.prim('Derive').fire('click');
  await until(function () { return K.tas[1].value; });
  ok(K.tas[1].value === '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8', 'hkdf: RFC 5869 test case 3');

  /* HOTP RFC 4226 and TOTP RFC 6238 (SHA-1) */
  var realNow = Date.now; Date.now = function () { return 59000; };
  var T = mount('totp');
  set(T.field('Secret format'), 'utf8'); set(T.tas[0], '12345678901234567890');
  set(T.field('Digits'), '8'); await until(function () { return T.tas[1].value.length === 8; });
  ok(T.tas[1].value === '94287082', 'totp: RFC 6238 at t=59');
  set(T.field('Mode'), 'hotp'); set(T.field('Digits'), '6');
  // Codes are computed asynchronously, so wait for the expected one (a wrong code times out and fails)
  var want = ['755224', '287082', '359152'], hotp = [];
  for (var n = 0; n < 3; n++) { set(T.field('Counter'), String(n)); await until(function () { return T.tas[1].value === want[n]; }); hotp.push(T.tas[1].value); }
  ok(hotp.join(',') === want.join(','), 'hotp: RFC 4226 counters 0-2');
  Date.now = realNow;

  /* Ed25519 RFC 8032 test 2 (deterministic) and ECDSA P-256 DER checked by Node */
  var S = mount('signature');
  var pemOf = function (label, h) { return '-----BEGIN ' + label + '-----\n' + Buffer.from(h, 'hex').toString('base64') + '\n-----END ' + label + '-----'; };
  set(S.field('Algorithm'), 'Ed25519'); set(S.field('Signature format'), 'hex');
  set(S.field('Private key').children[0], pemOf('PRIVATE KEY', '302e020100300506032b657004220420' + '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb'));
  set(S.tas[0], 'r'); S.prim('Sign').fire('click');
  await until(function () { return S.tas[1].value; });
  ok(S.tas[1].value === '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00', 'ed25519: RFC 8032 test 2');
  var kp = nc.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  set(S.field('Algorithm'), 'P-256'); set(S.field('Signature encoding'), 'der'); set(S.field('Signature format'), 'base64');
  set(S.field('Private key').children[0], kp.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  var derOk = true;
  for (var i = 0; i < 20; i++) {
    S.tas[1].value = ''; set(S.tas[0], 'msg ' + i); S.prim('Sign').fire('click');
    await until(function () { return S.tas[1].value; });
    if (!nc.verify('sha256', Buffer.from('msg ' + i), { key: kp.publicKey, dsaEncoding: 'der' }, Buffer.from(S.tas[1].value, 'base64'))) derOk = false;
  }
  ok(derOk, 'ecdsa: 20 DER signatures verify in Node');

  /* Ed448: RFC 8032 section 7.4, 1-octet message */
  set(S.field('Algorithm'), 'Ed448'); set(S.field('Message format'), 'hex'); set(S.field('Signature format'), 'hex');
  set(S.field('Private key').children[0], 'c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e');
  set(S.field('Public key').children[0], '43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480');
  S.tas[1].value = ''; set(S.tas[0], '03'); S.prim('Sign').fire('click');
  await until(function () { return S.tas[1].value; });
  ok(S.tas[1].value === '26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00', 'ed448: RFC 8032 1-octet vector');
  set(S.field('Message format'), 'utf8');

  /* RSA-PSS and PKCS#1 v1.5: keys made in the tool, signatures checked by Node */
  var rsaOk = [];
  for (var ra of [['RSA-PSS', nc.constants.RSA_PKCS1_PSS_PADDING], ['RSA-PKCS1', nc.constants.RSA_PKCS1_PADDING]]) {
    set(S.field('Algorithm'), ra[0]); set(S.field('Hash'), 'SHA-384'); set(S.field('Signature format'), 'base64');
    S.field('Public key').children[0].value = ''; S.byTitle('Generate keypair').fire('click');
    await until(function () { return /BEGIN PUBLIC KEY/.test(S.field('Public key').children[0].value); }, 20000);
    S.tas[1].value = ''; set(S.tas[0], 'rsa message'); S.prim('Sign').fire('click');
    await until(function () { return S.tas[1].value; }, 10000);
    rsaOk.push(nc.verify('sha384', Buffer.from('rsa message'), { key: S.field('Public key').children[0].value, padding: ra[1], saltLength: 48 }, Buffer.from(S.tas[1].value, 'base64')));
  }
  ok(rsaOk.join() === 'true,true', 'rsa-pss / pkcs1: signatures from the tool verify in Node (' + rsaOk.join() + ')');

  /* secp256k1 and post-quantum: generate, sign, verify, and reject a changed message */
  var pqBad = [];
  for (var pa of ['secp256k1', 'ML-DSA-44', 'ML-DSA-87', 'SLH-SHA2-128f', 'SLH-SHAKE-128f', 'Falcon-512']) {
    set(S.field('Algorithm'), pa); S.field('Public key').children[0].value = ''; S.byTitle('Generate keypair').fire('click');
    await until(function () { return S.field('Public key').children[0].value; }, 20000);
    S.tas[1].value = ''; set(S.tas[0], 'post-quantum message'); S.prim('Sign').fire('click');
    await until(function () { return S.tas[1].value; }, 20000);
    toasts.length = 0; S.byTitle('Verify').fire('click'); await until(function () { return toasts.length; }, 20000);
    var good = /^success: Valid/.test(last());
    set(S.tas[0], 'post-quantum messagE'); toasts.length = 0; S.byTitle('Verify').fire('click'); await until(function () { return toasts.length; }, 20000);
    if (!good || !/Invalid signature/.test(last())) pqBad.push(pa);
  }
  ok(pqBad.length === 0, 'signatures: secp256k1, ML-DSA, SLH-DSA and Falcon verify, and a changed message fails' + (pqBad.length ? ': ' + pqBad.join(', ') : ''));
  set(S.field('Public key').children[0], S.field('Public key').children[0].value); S.field('Private key').children[0].value = '';
  S.byTitle('Detect').fire('click');
  ok(/Detected Falcon-512 public key/.test(last()), 'signatures: Detect recognises a raw Falcon-512 key by its size');

  /* File Viewer: every input format gives back the same bytes, and the type comes from the leading bytes */
  var FV = mount('fileview'), fvIn = FV.tas[0];
  var fvName = function () { return FV.byClass('sel-name').children[0].textContent.trim(); };
  var fvDesc = function () { return FV.byClass('sel-desc').textContent; };
  var fv = function (text, fmt) { set(fvIn, text); set(FV.field('Input format'), fmt || 'auto'); return fvName(); };
  var png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64'), pb = Array.from(png);
  var h2 = function (b) { return ('0' + b.toString(16)).slice(-2); }, pngSize = png.length + ' bytes';
  var b32 = function (b) { var A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', r = '', buf = 0, bits = 0; b.forEach(function (x) { buf = (buf << 8) | x; bits += 8; while (bits >= 5) { r += A[(buf >>> (bits - 5)) & 31]; bits -= 5; } }); if (bits) r += A[(buf << (5 - bits)) & 31]; while (r.length % 8) r += '='; return r; };
  var xxd = []; for (var xo = 0; xo < pb.length; xo += 16) { var xr = pb.slice(xo, xo + 16); xxd.push(('0000000' + xo.toString(16)).slice(-8) + ': ' + (xr.map(h2).join('').match(/.{1,4}/g).join(' ') + new Array(41).join(' ')).slice(0, 40) + '  ' + xr.map(function (b) { return b >= 32 && b < 127 ? String.fromCharCode(b) : '.'; }).join('')); }
  var fvCases = [
    ['Base64', png.toString('base64')],
    ['Base64 / Base64URL', png.toString('base64url'), 'base64'],
    ['Hexadecimal', png.toString('hex')],
    ['Hexadecimal', pb.map(function (b) { return '\\x' + h2(b); }).join('')],
    ['Hexadecimal', 'unsigned char png[] = {' + pb.map(function (b) { return '0x' + h2(b); }).join(', ') + '};'],
    ['Hexadecimal', pb.map(h2).join(':').toUpperCase()],
    ['Hex dump', xxd.join('\n')],
    ['Binary', pb.map(function (b) { return ('0000000' + b.toString(2)).slice(-8); }).join(' ')],
    ['Decimal bytes', '[' + pb.join(', ') + ']'],
    ['Decimal bytes', pb.map(function (b) { return b > 127 ? b - 256 : b; }).join(', ')],
    ['Octal bytes', pb.map(function (b) { return b.toString(8); }).join(' '), 'octal'],
    ['Percent-encoding', pb.map(function (b) { return '%' + h2(b); }).join('')],
    ['Data URI', 'data:image/png;base64,' + png.toString('base64')],
    ['Escaped string', "b'" + pb.map(function (b) { return b >= 32 && b < 127 && b !== 39 && b !== 92 ? String.fromCharCode(b) : '\\x' + h2(b); }).join('') + "'"],
    ['Base32', b32(pb)]
  ];
  var fvBad = [];
  fvCases.forEach(function (c) {
    var got = fv(c[1], c[2]);
    if (got !== 'PNG image' || fvDesc().indexOf(pngSize) < 0 || fvDesc().indexOf('read as ' + c[0]) < 0) fvBad.push(c[0] + ' -> ' + got + ' | ' + fvDesc());
  });
  ok(fvBad.length === 0, 'file viewer: each input format decodes the PNG and is detected' + (fvBad.length ? ': ' + fvBad.join('; ') : ''));
  ok(!FV.byTitle('Download').disabled && FV.byClass('fv-view').children[0].tagName === 'IMG', 'file viewer: an image is shown as an image and can be downloaded');
  var fvTypes = [
    ['%PDF-1.7\n%\xe2\xe3\n1 0 obj', 'text', 'PDF document'], ['{"a": [1, 2]}', 'auto', 'JSON'], ['<!doctype html><p>Hi</p>', 'auto', 'HTML page'],
    ['<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>', 'auto', 'SVG image'], ['<?xml version="1.0"?><a/>', 'auto', 'XML document'],
    ['504b0304140000000000' + Buffer.from('[Content_Types].xml word/document.xml').toString('hex'), 'hex', 'Word document'], ['504b030414000000', 'hex', 'ZIP archive'],
    ['1f8b0800000000000003', 'hex', 'Gzip archive'], ['7f454c46020101000000', 'hex', 'ELF executable'], ['cafebabe00000034', 'hex', 'Java class file'],
    ['000000206674797069736f6d', 'hex', 'MP4 video'], ['0000001c667479704d344120', 'hex', 'M4A audio'], ['52494646000000005745425056503820', 'hex', 'WebP image'],
    ['data:text/csv,a%2Cb%0A1%2C2', 'auto', 'CSV'], ['just some words', 'auto', 'Plain text'], ['00ff10ee20dd', 'hex', 'Binary data']
  ];
  var fvTypeBad = fvTypes.filter(function (c) { return fv(c[0], c[1]) !== c[2]; }).map(function (c) { return c[2] + ' got ' + fvName(); });
  ok(fvTypeBad.length === 0, 'file viewer: file types are named from their leading bytes' + (fvTypeBad.length ? ': ' + fvTypeBad.join('; ') : ''));
  var rnd = require('crypto').randomBytes(300); rnd[0] = 0; fv(rnd.toString('hex'), 'hex');
  var dumpTxt = FV.byClass('fv-dump').textContent;
  ok(fv(dumpTxt, 'auto') === 'Binary data' && /300 bytes · read as Hex dump \(detected\)/.test(fvDesc()), 'file viewer: its own hex dump of unknown bytes reads back as the same bytes');
  set(FV.field('File type'), 'txt'); fv(png.toString('base64'));
  ok(fvName() === 'Plain text', 'file viewer: File type overrides the detected type');
  set(FV.field('File type'), 'auto');
  ok(fv('zz', 'hex') === 'Cannot read the input' && FV.byTitle('Download').disabled, 'file viewer: a value that is not in the chosen format is reported, and nothing can be saved');
  var fvPick = all(FV.root).filter(function (n) { return n.attrs.type === 'file'; })[0];
  fv('', 'auto'); fvPick.files = [new File([png], 'dot.png', { type: 'image/png' })]; fvPick.fire('change');
  await until(function () { return fvName() === 'PNG image'; });
  ok(fvIn.value === png.toString('base64') && FV.field('File name').value === 'dot.png', 'file viewer: a chosen file is shown, and its Base64 and name fill the fields');
  var fvPickFile = async function (bytes, name, want) { fvPick.files = [new File([bytes], name)]; fvPick.fire('change'); await until(function () { return fvIn.value === Buffer.from(bytes).toString('base64') && fvName() === want; }); };
  var fvWarn = FV.byClass('fv-warn');
  await fvPickFile(Buffer.from('7f454c46020101000000', 'hex'), 'invoice.pdf', 'ELF executable');
  ok(fvWarn.classList.contains('on') && /Named invoice\.pdf \(PDF document\), but the bytes are ELF executable/.test(fvWarn.textContent), 'file viewer: warns when the name hides the real type');
  set(FV.field('File name'), 'tool.so');
  ok(!fvWarn.classList.contains('on'), 'file viewer: the warning goes once the name fits the bytes');
  await fvPickFile(Buffer.from('504b030414000000', 'hex'), 'report.docx', 'ZIP archive');
  ok(!fvWarn.classList.contains('on'), 'file viewer: no warning for a name of the same container (a .docx is a ZIP)');
  var zl = require('zlib'), inner = Buffer.from('hello from inside the archive'), zBad = [];
  for (var zc of [[zl.gzipSync, 'notes.txt.gz', 'Gzip archive', 'notes.txt'], [zl.deflateSync, 'notes.zlib', 'Zlib compressed data', 'notes'], [zl.deflateRawSync, 'notes.bin', 'Binary data', 'notes.bin']]) {
    await fvPickFile(zc[0](inner), zc[1], zc[2]);
    FV.byTitle('Decompress').fire('click');
    await until(function () { return fvIn.value === inner.toString('base64'); });
    if (fvName() !== 'Plain text' || FV.field('File name').value !== zc[3]) zBad.push(zc[2] + ' -> ' + fvName() + ' ' + FV.field('File name').value);
  }
  ok(zBad.length === 0, 'file viewer: Decompress opens Gzip, Zlib and raw Deflate data' + (zBad.length ? ': ' + zBad.join('; ') : ''));
  fv('', 'auto');
  FV.byClass('io').fire('paste', { clipboardData: { files: [new File([png], 'image.png', { type: 'image/png' })] } });
  await until(function () { return fvName() === 'PNG image'; });
  ok(FV.field('File name').value === 'image.png', 'file viewer: a pasted image is loaded like a chosen file');
  var convSel = FV.field('Convert input to').children[0], convBtn = all(FV.root).filter(function (n) { return n.tagName === 'BUTTON' && n.textContent === 'Convert'; })[0], convBad = [];
  convSel.options.map(function (o) { return o.value; }).filter(function (v) { return v !== 'text'; }).forEach(function (v) {
    fv(png.toString('base64'), 'base64'); set(convSel, v); convBtn.fire('click');
    if (fvIn.value === png.toString('base64') && v !== 'base64' || fvName() !== 'PNG image' || fvDesc().indexOf(pngSize) < 0) convBad.push(v + ' -> ' + fvName() + ' | ' + fvDesc());
  });
  ok(convBad.length === 0 && convSel.options.length === 17, 'file viewer: Convert rewrites the input in every format and it reads back as the same file' + (convBad.length ? ': ' + convBad.join('; ') : ''));
  set(convSel, 'text'); toasts.length = 0; convBtn.fire('click');
  ok(/not UTF-8 text/.test(last()), 'file viewer: Convert to text refuses bytes that are not text');
  fv('café ☕', 'text'); set(convSel, 'binary'); convBtn.fire('click'); set(convSel, 'text'); convBtn.fire('click');
  ok(fvIn.value === 'café ☕' && FV.field('Input format').value === 'text', 'file viewer: text converts out and back unchanged');
  fv(png.toString('base64'), 'base64');
  set(FV.field('View'), 'hex');
  var fvKid = function () { return FV.byClass('fv-view').children[0]; };
  ok(fvKid().tagName === 'PRE' && fvKid().className === 'fv-dump' && /^00000000  89 50 4e 47/.test(fvKid().textContent), 'file viewer: View Hex dump shows any file as a dump');
  set(FV.field('View'), 'text');
  ok(fvKid().tagName === 'PRE' && /PNG/.test(fvKid().textContent), 'file viewer: View Text shows the bytes as text');
  set(FV.field('View'), 'preview');
  ok(fvKid().tagName === 'IMG', 'file viewer: View Preview shows the image again');

  /* File Metadata: reads, edits, removes and cleans; every change is read back from the rewritten bytes */
  var MD = mount('metadata'), mdPick = all(MD.root).filter(function (n) { return n.attrs.type === 'file'; })[0], mdOut = null, dl0 = CK.download;
  var mdName = function () { return MD.byClass('sel-name').children[0].textContent.trim(); };
  var mdNodes = function (c) { return all(MD.byClass('mt-list')).filter(function (n) { return n.className === c; }); };
  var mdRow = function (label) { return mdNodes('mt-row').filter(function (r) { return r.children[0].textContent === label; })[0]; };
  var mdVal = function (label) { var r = mdRow(label); return r && (r.children[1].tagName === 'INPUT' ? r.children[1].value : r.children[1].textContent); };
  var mdGroups = function () { return mdNodes('mt-group').map(function (g) { return g.children[0].children[0].textContent; }); };
  var mdLoad = async function (bytes, name) { MD.byTitle('Clear').fire('click'); mdPick.files = [new File([bytes], name)]; mdPick.fire('change'); await until(function () { return !/^(File Metadata|Reading\.\.\.)$/.test(mdName()); }); };
  var mdDo = async function (fire) { var n = toasts.length; fire(); await until(function () { return toasts.length > n && !/^Reading/.test(mdName()); }); await sleep(20); };
  var mdEdit = function (label, v) { return mdDo(function () { var i = mdRow(label).children[1]; i.value = v; i.fire('change'); }); };
  var mdRemove = function (label) { return mdDo(function () { mdRow(label).children[2].fire('click'); }); };
  var mdAdd = function (key, v) { return mdDo(function () { var a = MD.byClass('mt-add'); a.children[0].value = key; a.children[1].value = v; a.children[2].fire('click'); }); };
  var mdClean = function () { return mdDo(function () { MD.byTitle('Strip').fire('click'); }); };
  var mdSave = function () { mdOut = null; MD.byTitle('Download').fire('click'); return Buffer.from(mdOut); };
  CK.download = function (b) { mdOut = b; };
  var jpg = Buffer.from('/9j/4AAQSkZJRgABAQAAAQABAAD/4QC8RXhpZgAATU0AKgAAAAgABAEPAAIAAAAGAAAAPgESAAMAAAABAAYAAAE7AAIAAAAJAAAARIglAAQAAAABAAAATgAAAABDYW5vbgBKYW5lIERvZQAAAAQAAQACAAAAAk4AAAAAAgAFAAAAAwAAAIQAAwACAAAAAlcAAAAABAAFAAAAAwAAAJwAAAAAAAAAMwAAAAEAAAAeAAAAAQAAABkAAAACAAAAAAAAAAEAAAAHAAAAAQAAAY8AAAAK//4ABGhp/9sAQwAoHB4jHhkoIyEjLSsoMDxkQTw3Nzx7WF1JZJGAmZaPgIyKoLTmw6Cq2q2KjMj/y9ru9f///5vB////+v/m/f/4/9sAQwErLS08NTx2QUF2+KWMpfj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4/8AAEQgAAQABAwEiAAIRAQMRAf/EAB8AAAEFAQEBAQEBAAAAAAAAAAABAgMEBQYHCAkKC//EALUQAAIBAwMCBAMFBQQEAAABfQECAwAEEQUSITFBBhNRYQcicRQygZGhCCNCscEVUtHwJDNicoIJChYXGBkaJSYnKCkqNDU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6g4SFhoeIiYqSk5SVlpeYmZqio6Slpqeoqaqys7S1tre4ubrCw8TFxsfIycrS09TV1tfY2drh4uPk5ebn6Onq8fLz9PX29/j5+v/EAB8BAAMBAQEBAQEBAQEAAAAAAAABAgMEBQYHCAkKC//EALURAAIBAgQEAwQHBQQEAAECdwABAgMRBAUhMQYSQVEHYXETIjKBCBRCkaGxwQkjM1LwFWJy0QoWJDThJfEXGBkaJicoKSo1Njc4OTpDREVGR0hJSlNUVVZXWFlaY2RlZmdoaWpzdHV2d3h5eoKDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uLj5OXm5+jp6vLz9PX29/j5+v/aAAwDAQACEQMRAD8AZRRRWB2H/9lUUkFJTA==', 'base64');
  var jpgScan = jpg.subarray(jpg.indexOf(Buffer.from([0xFF, 0xDA])), jpg.length - 5); // the image itself: unchanged by every edit
  await mdLoad(jpg, 'photo.jpg');
  ok(mdName() === 'JPEG image' && mdVal('Artist') === 'Jane Doe' && mdVal('Camera make') === 'Canon' && mdVal('Orientation') === 'Rotated 90° clockwise', 'metadata: JPEG EXIF fields read with names and meanings');
  ok(mdVal('Position') === '51.503472, -0.127750' && mdVal('Comment') === 'hi' && mdVal('Hidden data') === '5 bytes', 'metadata: GPS position in decimal degrees, comment, and data after the image');
  ok(/includes a GPS location/.test(MD.byClass('sel-desc').textContent), 'metadata: the summary warns about a GPS location');
  await mdEdit('Artist', 'Ann ✓'); await mdRemove('Camera make'); await mdAdd('exif:33432', 'CC-BY');
  ok(mdVal('Artist') === 'Ann ✓' && !mdRow('Camera make') && mdVal('Copyright') === 'CC-BY' && mdVal('Position'), 'metadata: EXIF edit, remove and add are read back from the new file, other fields kept');
  var jEd = mdSave();
  ok(jEd.indexOf(jpgScan) > 0, 'metadata: the edited JPEG keeps the image data byte for byte');
  await mdClean();
  ok(mdGroups().join() === 'EXIF' && mdVal('Orientation') && !mdRow('Artist') && !mdRow('Comment') && !mdRow('Hidden data') && /kept: Orientation/.test(last()), 'metadata: Strip keeps only the orientation by default');
  var jCl = mdSave();
  ok(jCl.indexOf(jpgScan) > 0 && jCl.indexOf('Jane') < 0 && jCl.indexOf('Ann') < 0 && jCl.indexOf('TRAIL') < 0, 'metadata: the cleaned JPEG holds no trace of the old values');
  MD.root.className = 'tool'; // Reset gets its Undo inside a tool
  MD.byTitle('Reset').fire('click');
  ok(mdName() === 'File Metadata' && !mdNodes('mt-row').length && /Reset complete/.test(last()), 'metadata: Reset clears the file');
  await mdDo(function () { toastAct(); });
  ok(mdName() === 'JPEG image' && mdVal('Orientation') && !mdRow('Artist') && /changed/.test(MD.byClass('sel-desc').textContent), 'metadata: Undo after Reset brings back the file with its changes');
  // Numbers, the EXIF user comment and XMP values edit too; a number field refuses text
  await mdLoad(Buffer.from('/9j/4AAQSkZJRgABAQAAAQABAAD/4QBYRXhpZgAATU0AKgAAAAgAAgEaAAUAAAABAAAAJodpAAQAAAABAAAALgAAAAAAAABIAAAAAQABkoYAAQAAABAAAABAAAAAAEFTQ0lJAAAAb2xkIG5vdGX/4QFiaHR0cDovL25zLmFkb2JlLmNvbS94YXAvMS4wLwA8eDp4bXBtZXRhIHhtbG5zOng9ImFkb2JlOm5zOm1ldGEvIj48cmRmOlJERiB4bWxuczpyZGY9Imh0dHA6Ly93d3cudzMub3JnLzE5OTkvMDIvMjItcmRmLXN5bnRheC1ucyMiPjxyZGY6RGVzY3JpcHRpb24geG1sbnM6cGRmPSJodHRwOi8vbnMuYWRvYmUuY29tL3BkZi8xLjMvIiB4bWxuczpkYz0iaHR0cDovL3B1cmwub3JnL2RjL2VsZW1lbnRzLzEuMS8iIHBkZjpBdXRob3I9IkphbmUiPjxkYzpzdWJqZWN0PjxyZGY6QmFnPjxyZGY6bGk+YTwvcmRmOmxpPjwvcmRmOkJhZz48L2RjOnN1YmplY3Q+PC9yZGY6RGVzY3JpcHRpb24+PC9yZGY6UkRGPjwveDp4bXBtZXRhPv/bAEMAKBweIx4ZKCMhIy0rKDA8ZEE8Nzc8e1hdSWSRgJmWj4CMiqC05sOgqtqtiozI/8va7vX///+bwf////r/5v3/+P/bAEMBKy0tPDU8dkFBdviljKX4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+Pj4+P/AABEIAAEAAQMBIgACEQEDEQH/xAAfAAABBQEBAQEBAQAAAAAAAAAAAQIDBAUGBwgJCgv/xAC1EAACAQMDAgQDBQUEBAAAAX0BAgMABBEFEiExQQYTUWEHInEUMoGRoQgjQrHBFVLR8CQzYnKCCQoWFxgZGiUmJygpKjQ1Njc4OTpDREVGR0hJSlNUVVZXWFlaY2RlZmdoaWpzdHV2d3h5eoOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4eLj5OXm5+jp6vHy8/T19vf4+fr/xAAfAQADAQEBAQEBAQEBAAAAAAAAAQIDBAUGBwgJCgv/xAC1EQACAQIEBAMEBwUEBAABAncAAQIDEQQFITEGEkFRB2FxEyIygQgUQpGhscEJIzNS8BVictEKFiQ04SXxFxgZGiYnKCkqNTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqCg4SFhoeIiYqSk5SVlpeYmZqio6Slpqeoqaqys7S1tre4ubrCw8TFxsfIycrS09TV1tfY2dri4+Tl5ufo6ery8/T19vf4+fr/2gAMAwEAAhEDEQA/AGUUUVZB/9k=', 'base64'), 'xmp.jpg');
  await mdEdit('Horizontal resolution', 'abc');
  ok(/error: Type a number/.test(last()) && mdVal('Horizontal resolution') === '72', 'metadata: a number field refuses text and keeps its value');
  await mdEdit('Horizontal resolution', '300.5'); await mdEdit('User comment', 'Señor ✓'); await mdEdit('pdf:Author', 'Ann "A" <b>'); await mdEdit('Keywords (dc:subject)', 'x; y');
  var xOut = mdSave().toString('latin1');
  ok(mdVal('Horizontal resolution') === '300.5' && mdVal('User comment') === 'Señor ✓' && mdVal('pdf:Author') === 'Ann "A" <b>' && mdVal('Keywords (dc:subject)') === 'x; y', 'metadata: EXIF number, user comment and XMP values edited and read back');
  ok(xOut.indexOf('pdf:Author="Ann &quot;A&quot; &lt;b&gt;"') > 0 && xOut.indexOf('<rdf:li>x</rdf:li><rdf:li>y</rdf:li>') > 0 && xOut.indexOf('UNICODE') > 0, 'metadata: XMP values are escaped in place and a list takes "a; b" as items');
  await mdRemove('pdf:Author');
  ok(!mdRow('pdf:Author') && mdVal('Keywords (dc:subject)') === 'x; y', 'metadata: one XMP property removed, the rest kept');


  // PNG: text chunks are added with a valid checksum, and Unicode goes into iTXt
  await mdLoad(png, 'dot.png');
  ok(mdName() === 'PNG image' && /No metadata/.test(MD.byClass('sel-desc').textContent), 'metadata: a bare PNG has no metadata');
  await mdAdd('png:Author', 'Jane'); await mdAdd('png:Title', 'Café ☕');
  var pOut = mdSave(), pBad = [];
  for (var pp = 8; pp < pOut.length;) { var pn = pOut.readUInt32BE(pp); if (require('zlib').crc32(pOut.subarray(pp + 4, pp + 8 + pn)) !== pOut.readUInt32BE(pp + 8 + pn)) pBad.push(pOut.toString('latin1', pp + 4, pp + 8)); pp += 12 + pn; }
  ok(mdVal('Author') === 'Jane' && mdVal('Title') === 'Café ☕' && pOut.indexOf('iTXtTitle') > 0 && !pBad.length, 'metadata: PNG text chunks added with valid CRCs' + (pBad.length ? ' (bad: ' + pBad + ')' : ''));

  // PDF: an incremental update, with the earlier values blanked in place
  var pdfObjs = ['<< /Type /Catalog /Pages 2 0 R >>', '<< /Type /Pages /Kids [3 0 R] /Count 1 >>', '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] >>', '<< /Title (Secret plan) /Author (Jane Doe) >>'];
  var pdf = '%PDF-1.4\n', pdfOff = [];
  pdfObjs.forEach(function (o, i) { pdfOff.push(pdf.length); pdf += (i + 1) + ' 0 obj\n' + o + '\nendobj\n'; });
  pdf += 'xref\n0 5\n0000000000 65535 f\r\n' + pdfOff.map(function (o) { return ('000000000' + o).slice(-10) + ' 00000 n\r\n'; }).join('') + 'trailer\n<< /Size 5 /Root 1 0 R /Info 4 0 R >>\nstartxref\n' + pdf.length + '\n%%EOF\n';
  await mdLoad(Buffer.from(pdf, 'latin1'), 'plan.pdf');
  ok(mdName() === 'PDF document' && mdVal('Title') === 'Secret plan' && mdVal('Author') === 'Jane Doe', 'metadata: PDF document information read');
  await mdEdit('Title', 'Público'); await mdRemove('Author');
  var pdfOut = mdSave().toString('latin1');
  ok(mdVal('Title') === 'Público' && !mdRow('Author') && pdfOut.indexOf('Jane') < 0 && pdfOut.indexOf('Secret') < 0 && /\/Prev \d+/.test(pdfOut) && pdfOut.indexOf(pdf.slice(0, pdfOff[3])) === 0, 'metadata: PDF edits are an update after the untouched original, old values blanked');

  // Word: properties inside the ZIP, rewritten and read back
  var docx = Buffer.from('UEsDBBQAAAAIAL2Jgl3dWoYNDwAAAA0AAAARAAAAd29yZC9kb2N1bWVudC54bWyzKbdKyU8uzU3NK9G3AwBQSwMEFAAAAAgAvYmCXYG6wyNUAAAAeQAAABEAAABkb2NQcm9wcy9jb3JlLnhtbLNJLrBKzi9KDSjKL0gtKslMLVaoyM3JK7ZKLrBVqlCCclKSbZUqlexsUpKtSjJLclLtAo1t9OEckHByUWpiSX6RnVdiXqqCS34qWBomaKOPYYsdAFBLAQIUABQAAAAIAL2Jgl3dWoYNDwAAAA0AAAARAAAAAAAAAAAAAACAAQAAAAB3b3JkL2RvY3VtZW50LnhtbFBLAQIUABQAAAAIAL2Jgl2BusMjVAAAAHkAAAARAAAAAAAAAAAAAACAAT4AAABkb2NQcm9wcy9jb3JlLnhtbFBLBQYAAAAAAgACAH4AAADBAAAAAAA=', 'base64');
  await mdLoad(docx, 'report.docx');
  ok(mdName() === 'Word document' && mdVal('Title') === 'Q3' && mdVal('Author') === 'Jane Doe', 'metadata: Word document properties read from the ZIP');
  await mdEdit('Title', 'A <b> & c'); await mdAdd('docProps/core.xml|cp:keywords', 'k1');
  ok(mdVal('Title') === 'A <b> & c' && mdVal('Keywords') === 'k1' && mdVal('Author') === 'Jane Doe', 'metadata: Word properties edited and added, with XML escaping');
  await mdClean();
  ok(/No metadata/.test(MD.byClass('sel-desc').textContent) && mdSave().indexOf('Jane') < 0, 'metadata: Word Strip empties the properties');

  // MP3: an ID3 version 2.3 tag in front of the audio
  var id3f = function (id, s) { return Buffer.concat([Buffer.from(id), Buffer.from([0, 0, 0, s.length + 1, 0, 0, 0]), Buffer.from(s, 'latin1')]); };
  var id3b = Buffer.concat([id3f('TIT2', 'Song'), id3f('TPE1', 'Jane Doe')]), mp3Audio = Buffer.from([0xFF, 0xFB, 0x90, 0x64, 1, 2, 3, 4]);
  await mdLoad(Buffer.concat([Buffer.from('ID3'), Buffer.from([3, 0, 0, 0, 0, 0, id3b.length]), id3b, mp3Audio]), 'song.mp3');
  ok(mdName() === 'MP3 audio' && mdVal('Title') === 'Song' && mdVal('Artist') === 'Jane Doe', 'metadata: MP3 ID3 tags read');
  await mdEdit('Title', 'Né'); await mdAdd('id3:TALB', 'Album');
  ok(mdVal('Title') === 'Né' && mdVal('Album') === 'Album' && mdVal('Artist') === 'Jane Doe', 'metadata: ID3 frames edited and added');
  await mdClean();
  ok(mdSave().equals(mp3Audio), 'metadata: MP3 Strip leaves only the audio');

  await mdLoad(Buffer.from('just some text'), 'notes.txt');
  ok(mdName() === 'Unsupported file' && /JPEG, PNG/.test(mdNodes('mt-note')[0].textContent), 'metadata: an unsupported file lists the supported types');
  CK.download = dl0;

  /* Tools load on first open: every tool has a script, and lists each library its code uses */
  var appSrc = fs.readFileSync(path.join(ROOT, 'assets/js/app.js'), 'utf8'), libGaps = [];
  var USES = [[/\bNoble\b/, 'vendor/noble.min.js'], [/CryptoJS/, 'vendor/crypto-js.min.js'], [/\bHashLib\b/, 'vendor/hashlib.js'], [/dcodeIO/, 'vendor/bcrypt.min.js'],
    [/\bargon2\./, 'vendor/argon2-bundled.min.js'], [/\bqrcode\(/, 'vendor/qrcode.min.js'], [/CK\.hashAlgos\.filter/, 'tools/hash.js'], [/CK\.byte(De|En)coders\[/, 'tools/encode.js']];
  (appSrc.match(/\{ id:'[^\n]*/g) || []).forEach(function (row) {
    var id = /id:'([\w-]+)'/.exec(row)[1], libs = (/libs:\[([^\]]*)\]/.exec(row) || [, ''])[1];
    var file = path.join(ROOT, 'assets/js/tools/' + id + '.js');
    if (!fs.existsSync(file)) { libGaps.push(id + ': no script'); return; }
    var code = fs.readFileSync(file, 'utf8');
    USES.forEach(function (u) { if (u[0].test(code) && libs.indexOf(u[1]) < 0) libGaps.push(id + ' needs ' + u[1]); });
  });
  ok(libGaps.length === 0, 'tools: each has a script and lists the libraries it uses' + (libGaps.length ? ': ' + libGaps.join('; ') : ''));

  /* Offline cache: everything the app loads is precached, and a changed precached file needs a new CACHE version */
  var swSrc = fs.readFileSync(path.join(ROOT, 'sw.js'), 'utf8'), idx = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  var ASSETS = JSON.parse(swSrc.match(/var ASSETS = (\[[\s\S]*?\]);/)[1].replace(/'/g, '"'));
  var refs = (idx.match(/(?:src|href)="(assets\/[^"]+|manifest\.webmanifest)"/g) || []).map(function (r) { return r.replace(/^(?:src|href)="|"$/g, ''); }).concat(['assets/preview.html']);
  var notCached = refs.filter(function (r) { return ASSETS.indexOf(r) < 0; });
  ok(!notCached.length, 'sw.js precaches every file index.html loads' + (notCached.length ? ' (missing: ' + notCached.join(', ') + ')' : ''));
  var missing = ASSETS.filter(function (a) { return a !== './' && !fs.existsSync(path.join(ROOT, a)); });
  ok(!missing.length, 'every precached file exists' + (missing.length ? ' (missing: ' + missing.join(', ') + ')' : ''));
  try {
    var git = function () { return require('child_process').execFileSync('git', [].slice.call(arguments), { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); };
    var changed = (git('diff', '--name-only', 'HEAD') + git('ls-files', '--others', '--exclude-standard')).split(/\r?\n/).filter(Boolean);
    var cachedChanged = changed.filter(function (f) { return f === 'index.html' || ASSETS.indexOf(f) >= 0; });
    var headCache = (git('show', 'HEAD:sw.js').match(/var CACHE = '([^']+)'/) || [])[1], nowCache = swSrc.match(/var CACHE = '([^']+)'/)[1];
    ok(!cachedChanged.length || nowCache !== headCache, 'CACHE version bumped for changed precached files' +
      (cachedChanged.length && nowCache === headCache ? ' (still ' + nowCache + '; changed: ' + cachedChanged.slice(0, 5).join(', ') + ')' : ''));
  } catch (e) { console.log('skip: cache-bump check needs git'); }

  console.log((fails ? fails + ' FAILED, ' : '') + passes + ' passed');
  process.exit(fails ? 1 : 0);
})().catch(function (e) { console.log('CRASH', e); process.exit(1); });
