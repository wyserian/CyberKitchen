/*
   fileview.js - File Viewer
   Turns data written as text (Base64, a data URI, hexadecimal, a hex dump, binary, decimal or octal
   bytes, an escaped string, percent-encoding, Base32, Base58, Base62, ASCII85, UUEncode or
   quoted-printable) or a local file back into the file it holds. The type is named from the file's
   leading bytes and the file is shown in place: images, PDF, audio, video, fonts, web pages (scripts
   off), text, or a hex dump of anything else. Nothing is uploaded.
*/
(function () {
  'use strict';
  var ENC = new TextEncoder();

  /* ---- Input formats: text -> bytes ---- */

  // Inside a C / JavaScript / Python array literal: "unsigned char d[] = {0x89, ...};" or "[137, 80]"
  function inner(s) {
    var a = s.indexOf('{'), b = s.lastIndexOf('}');
    return a >= 0 && b > a ? s.slice(a + 1, b) : s.trim().replace(/^[\[(]|[\])];?$/g, '');
  }
  // One number per byte; negative values are signed bytes (Java byte[])
  function perByte(s, re, base, name) {
    var t = s.split(/[\s,;:\\]+/).filter(Boolean), out = new Uint8Array(t.length);
    for (var i = 0; i < t.length; i++) {
      var v = re.test(t[i]) ? parseInt(t[i], base) : NaN;
      if (!(v >= -128 && v <= 255)) throw new Error('"' + t[i].slice(0, 12) + '" is not a ' + name + ' byte (0 to 255)');
      out[i] = v & 255;
    }
    return out;
  }
  function fromBinary(s) {
    s = inner(s).replace(/0b/gi, ' ');
    if (/[01]{9}/.test(s)) { // one long run of bits: cut it into bytes
      s = s.replace(/[\s,;:]/g, '');
      if (s.length % 8) throw new Error(s.length + ' bits is not a whole number of bytes (a multiple of 8)');
      s = s.replace(/.{8}/g, '$& ');
    }
    return perByte(s, /^[01]{1,8}$/, 2, 'binary');
  }
  // xxd ("00000000: 8950 4e47  .PNG") or hexdump -C ("00000000  89 50 4e 47  |.PNG|"): drop offsets and the text column.
  // shortcut: a "*" line (repeated rows left out by hexdump) is not expanded; paste a dump made with -v if it has one.
  function fromDump(s) {
    var hex = s.split(/\r?\n/).map(function (line) {
      var m = /^\s*[0-9a-f]+(:?)\s+(.*)$/i.exec(line);
      if (!m) return '';
      var segs = m[2].replace(/\s*\|.*$/, '').split(/\s{2,}/), keep = [];
      // xxd puts the text column after the first double space, so only its first block is hex
      for (var i = 0; i < segs.length && !(m[1] && i > 0); i++) {
        if (!/^[0-9a-f]{2,}(\s[0-9a-f]{2,})*$/i.test(segs[i].trim())) break;
        keep.push(segs[i]);
      }
      return keep.join(' ');
    }).join(' ');
    return CK.hexToBytes(hex);
  }
  // A character written as itself stands for its UTF-8 bytes; returns the index of its last code unit
  function literal(out, s, i) {
    var cp = s.codePointAt(i), b = ENC.encode(String.fromCodePoint(cp));
    for (var k = 0; k < b.length; k++) out.push(b[k]);
    return cp > 0xffff ? i + 1 : i;
  }
  var ESC = { n: 10, r: 13, t: 9, a: 7, b: 8, f: 12, v: 11, e: 27 };
  // C, Python, JavaScript or shell escapes (\x89 \211 \n é), optionally quoted as b'...' or "..."
  function fromEscaped(s) {
    var m = /^\s*b?(['"])([\s\S]*)\1\s*$/.exec(s), out = [], r;
    if (m) s = m[2];
    for (var i = 0; i < s.length; i++) {
      if (s.charAt(i) !== '\\' || i === s.length - 1) { i = literal(out, s, i); continue; }
      var n = s.charAt(++i);
      if (n === 'x' && (r = /^[0-9a-f]{2}/i.exec(s.substr(i + 1, 2)))) { out.push(parseInt(r[0], 16)); i += 2; }
      else if (n === 'u' && (r = /^[0-9a-f]{4}/i.exec(s.substr(i + 1, 4)))) { literal(out, String.fromCharCode(parseInt(r[0], 16)), 0); i += 4; }
      else if ((r = /^[0-7]{1,3}/.exec(s.substr(i, 3)))) { out.push(parseInt(r[0], 8) & 255); i += r[0].length - 1; }
      else if (ESC[n] != null) out.push(ESC[n]);
      else i = literal(out, s, i); // \\ \" \' and anything else: the character itself
    }
    return new Uint8Array(out);
  }
  function fromPercent(s) {
    var out = [];
    s = s.trim();
    for (var i = 0; i < s.length; i++) {
      var h = s.substr(i + 1, 2);
      if (s.charAt(i) === '%' && /^[0-9a-f]{2}$/i.test(h)) { out.push(parseInt(h, 16)); i += 2; }
      else i = literal(out, s, i);
    }
    return new Uint8Array(out);
  }
  function fromDataUri(s) {
    var m = /^data:([^,]*),([\s\S]*)$/i.exec(s.trim());
    if (!m) throw new Error('A data URI looks like data:image/png;base64,iVBOR...');
    var meta = m[1].toLowerCase().split(';').map(function (x) { return x.trim(); });
    return { bytes: meta.indexOf('base64') >= 0 ? CK.unb64(m[2]) : fromPercent(m[2]), mime: meta[0] };
  }
  function bd(id) { return function (s) { return CK.byteDecoders[id](s); }; } // decoders shared with the Encoder / Decoder

  var READ = {
    base64: function (s) { return CK.unb64(s.replace(/-----[^-]+-----/g, '')); }, // PEM armour lines are dropped
    base32: bd('base32'), base58: bd('base58'), base62: bd('base62'), ascii85: bd('ascii85'), uuencode: bd('uuencode'),
    hex: function (s) { return CK.hexToBytes(inner(s)); },
    hexdump: fromDump,
    binary: fromBinary,
    decimal: function (s) { return perByte(inner(s), /^-?\d{1,3}$/, 10, 'decimal'); },
    octal: function (s) { return perByte(inner(s).replace(/0o/gi, ' '), /^[0-7]{1,3}$/, 8, 'octal'); },
    escaped: fromEscaped,
    percent: fromPercent,
    qp: bd('qp'),
    text: function (s) { return ENC.encode(s); }
  };
  var FORMATS = [
    { value: 'auto', label: 'Auto-detect' },
    { group: 'Base encodings', items: [['base64', 'Base64 / Base64URL'], ['base32', 'Base32'], ['base58', 'Base58'], ['base62', 'Base62'], ['ascii85', 'ASCII85 / Base85'], ['uuencode', 'UUEncode']] },
    { group: 'Byte values', items: [['hex', 'Hexadecimal'], ['hexdump', 'Hex dump'], ['binary', 'Binary'], ['decimal', 'Decimal bytes'], ['octal', 'Octal bytes']] },
    { group: 'Text', items: [['datauri', 'Data URI'], ['escaped', 'Escaped string'], ['percent', 'Percent-encoding'], ['qp', 'Quoted-printable'], ['text', 'Plain text (UTF-8)']] }
  ];
  var NAMES = {};
  FORMATS.forEach(function (g) { (g.items || []).forEach(function (it) { NAMES[it[0]] = it[1]; }); });

  function decode(text, fmt) { return fmt === 'datauri' ? fromDataUri(text) : { bytes: READ[fmt](text), mime: '' }; }

  // Best guess at how the input is written; plain text when nothing else fits
  function guess(s) {
    var t = s.trim(), c = t.replace(/\s/g, ''), body = inner(t);
    if (/^data:[^,]*,/i.test(t)) return 'datauri';
    if (/^begin [0-7]{3,4} /.test(t)) return 'uuencode';
    if (/^<~[\s\S]*~>$/.test(t)) return 'ascii85';
    if (/^[0-9a-f]{6,}(:\s|\s\s)[0-9a-f]{2}/i.test(t)) return 'hexdump';
    if (/^((0b)?[01]{8}[\s,]*)+$/i.test(t)) return 'binary';
    var toks = body.replace(/\\x|0x/gi, ' ').split(/[\s,;:-]+/).filter(Boolean);
    if (/^(0x|\\x)/i.test(body.trim()) || (toks.length > 1 && toks.every(function (x) { return /^[0-9a-f]{2}$/i.test(x); }))) {
      try { CK.hexToBytes(body); return 'hex'; } catch (e) { /* not only hex: an escaped string, say */ }
    }
    // Decimal lists have 1 and 3 digit values, so hex needs every group to be whole bytes
    if (/^[0-9a-f\s]+$/i.test(t) && t.split(/\s+/).every(function (x) { return x.length % 2 === 0; })) return 'hex';
    if (/^[\s\d,;-]+$/.test(body) && /\d[\s,;]+-?\d/.test(body)) { try { READ.decimal(t); return 'decimal'; } catch (e) { /* out of byte range */ } }
    if (/\\(x[0-9a-f]{2}|[0-7]{1,3}|[nrt])/i.test(t)) return 'escaped';
    if (/%[0-9a-f]{2}/i.test(t) && !/\s/.test(t)) return 'percent';
    if (/^-----BEGIN /.test(t)) return 'text';
    if (/^[A-Z2-7]+=*$/.test(c) && c.length % 8 === 0) return 'base32';
    if (!/[ \t]/.test(t) && /^[A-Za-z0-9+\/_-]+=*$/.test(c) && (c.length % 4 === 0 || /[-_]/.test(c)) && (c.length >= 16 || /[0-9+\/=]/.test(c))) {
      try { CK.unb64(c); return 'base64'; } catch (e) { /* not Base64 after all */ }
    }
    if ((t.match(/=[0-9A-F]{2}/g) || []).length > 1) return 'qp';
    return 'text';
  }

  /* ---- File types, named from the leading bytes (h: the first bytes as Latin-1 text,
     t: the whole file as UTF-8 text or null, tail: the last bytes as Latin-1 text) ---- */
  function sig(s, off) { return function (h) { return h.substr(off || 0, s.length) === s; }; }
  function riff(kind) { return function (h) { return h.slice(0, 4) === 'RIFF' && h.substr(8, 4) === kind; }; }
  function brand(re) { return function (h) { return h.substr(4, 4) === 'ftyp' && re.test(h.substr(8, 4)); }; }
  function zipHas(name) { return function (h, t, tail) { return h.slice(0, 4) === 'PK\x03\x04' && (h + tail).indexOf(name) > 0; }; } // names are in the central directory at the end
  function txt(re) { return function (h, t) { return t != null && re.test(t); }; }

  var TYPES = [], T = {};
  // rows: [id, label, mime, extension, test, kind if not the group's]
  function add(group, kind, rows) {
    rows.forEach(function (r) { var t = { id: r[0], label: r[1], mime: r[2], ext: r[3], test: r[4], kind: r[5] || kind, group: group }; TYPES.push(t); T[t.id] = t; });
  }
  // Listed in the order they are tried: specific signatures before the general ones they share
  add('Images', 'image', [
    ['png', 'PNG image', 'image/png', 'png', sig('\x89PNG\r\n\x1a\n')],
    ['jpg', 'JPEG image', 'image/jpeg', 'jpg', sig('\xff\xd8\xff')],
    ['gif', 'GIF image', 'image/gif', 'gif', sig('GIF8')],
    ['webp', 'WebP image', 'image/webp', 'webp', riff('WEBP')],
    ['bmp', 'BMP image', 'image/bmp', 'bmp', function (h) { return h.slice(0, 2) === 'BM' && h.substr(6, 4) === '\0\0\0\0'; }],
    ['ico', 'Icon', 'image/x-icon', 'ico', function (h) { return h.slice(0, 4) === '\0\0\x01\0' && h.charCodeAt(4) > 0; }],
    ['avif', 'AVIF image', 'image/avif', 'avif', brand(/^avi[fs]$/)],
    ['heic', 'HEIC image', 'image/heic', 'heic', brand(/^(hei[cx]|hev[cx]|mif1|msf1)$/)],
    ['tiff', 'TIFF image', 'image/tiff', 'tif', function (h) { return h.slice(0, 4) === 'II*\0' || h.slice(0, 4) === 'MM\0*'; }],
    ['psd', 'Photoshop document', 'image/vnd.adobe.photoshop', 'psd', sig('8BPS')],
    ['svg', 'SVG image', 'image/svg+xml', 'svg', txt(/^\s*(<\?xml[^>]*>\s*)?(<!--[\s\S]*?-->\s*|<!doctype[^>]*>\s*)*<svg[\s>]/i)]
  ]);
  add('Audio', 'audio', [
    ['mp3', 'MP3 audio', 'audio/mpeg', 'mp3', function (h) { return h.slice(0, 3) === 'ID3' || (h.charCodeAt(0) === 0xff && (h.charCodeAt(1) & 0xe6) === 0xe2); }],
    ['aac', 'AAC audio', 'audio/aac', 'aac', function (h) { return h.charCodeAt(0) === 0xff && (h.charCodeAt(1) & 0xf6) === 0xf0; }],
    ['wav', 'WAV audio', 'audio/wav', 'wav', riff('WAVE')],
    ['ogg', 'Ogg audio', 'audio/ogg', 'ogg', sig('OggS')],
    ['flac', 'FLAC audio', 'audio/flac', 'flac', sig('fLaC')],
    ['m4a', 'M4A audio', 'audio/mp4', 'm4a', brand(/^M4[AB] $/)],
    ['midi', 'MIDI', 'audio/midi', 'mid', sig('MThd')]
  ]);
  add('Video', 'video', [
    ['mov', 'QuickTime video', 'video/quicktime', 'mov', brand(/^qt  $/)],
    ['mp4', 'MP4 video', 'video/mp4', 'mp4', brand(/^[\x20-\x7e]{4}$/)],
    ['webm', 'WebM video', 'video/webm', 'webm', function (h) { return h.slice(0, 4) === '\x1a\x45\xdf\xa3' && h.slice(0, 64).indexOf('webm') > 0; }],
    ['mkv', 'Matroska video', 'video/x-matroska', 'mkv', sig('\x1a\x45\xdf\xa3')],
    ['avi', 'AVI video', 'video/x-msvideo', 'avi', riff('AVI ')]
  ]);
  add('Fonts', 'font', [
    ['woff2', 'WOFF2 font', 'font/woff2', 'woff2', sig('wOF2')],
    ['woff', 'WOFF font', 'font/woff', 'woff', sig('wOFF')],
    ['ttf', 'TrueType font', 'font/ttf', 'ttf', sig('\0\x01\0\0')],
    ['otf', 'OpenType font', 'font/otf', 'otf', sig('OTTO')]
  ]);
  add('Documents', 'bin', [
    ['pdf', 'PDF document', 'application/pdf', 'pdf', function (h) { return h.slice(0, 1024).indexOf('%PDF-') >= 0; }, 'pdf'],
    ['docx', 'Word document', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'docx', zipHas('word/')],
    ['xlsx', 'Excel workbook', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'xlsx', zipHas('xl/')],
    ['pptx', 'PowerPoint presentation', 'application/vnd.openxmlformats-officedocument.presentationml.presentation', 'pptx', zipHas('ppt/')],
    ['epub', 'EPUB e-book', 'application/epub+zip', 'epub', zipHas('mimetypeapplication/epub+zip')],
    ['ole', 'Office 97-2003 document', 'application/x-ole-storage', 'doc', sig('\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1')],
    ['rtf', 'Rich Text document', 'application/rtf', 'rtf', sig('{\\rtf'), 'text'],
    ['ps', 'PostScript document', 'application/postscript', 'ps', sig('%!PS'), 'text'],
    ['sqlite', 'SQLite database', 'application/vnd.sqlite3', 'sqlite', sig('SQLite format 3\0')]
  ]);
  add('Archives', 'bin', [
    ['apk', 'Android package', 'application/vnd.android.package-archive', 'apk', zipHas('AndroidManifest.xml')],
    ['jar', 'Java archive', 'application/java-archive', 'jar', zipHas('META-INF/MANIFEST.MF')],
    ['zip', 'ZIP archive', 'application/zip', 'zip', function (h) { return h.slice(0, 4) === 'PK\x03\x04' || h.slice(0, 4) === 'PK\x05\x06'; }],
    ['gz', 'Gzip archive', 'application/gzip', 'gz', sig('\x1f\x8b')],
    // Zlib header: 78 then a byte that makes the pair a multiple of 31 (78 01, 78 5E, 78 9C, 78 DA)
    ['zlib', 'Zlib compressed data', 'application/zlib', 'zlib', function (h, t) { return h.charCodeAt(0) === 0x78 && (0x7800 + h.charCodeAt(1)) % 31 === 0 && t == null; }],
    ['bz2', 'Bzip2 archive', 'application/x-bzip2', 'bz2', sig('BZh')],
    ['xz', 'XZ archive', 'application/x-xz', 'xz', sig('\xfd7zXZ\0')],
    ['zst', 'Zstandard archive', 'application/zstd', 'zst', sig('\x28\xb5\x2f\xfd')],
    ['7z', '7-Zip archive', 'application/x-7z-compressed', '7z', sig('7z\xbc\xaf\x27\x1c')],
    ['rar', 'RAR archive', 'application/vnd.rar', 'rar', sig('Rar!\x1a\x07')],
    ['tar', 'TAR archive', 'application/x-tar', 'tar', sig('ustar', 257)]
  ]);
  add('Programs', 'bin', [
    ['exe', 'Windows program (EXE / DLL)', 'application/vnd.microsoft.portable-executable', 'exe', function (h, t) { return h.slice(0, 2) === 'MZ' && t == null; }],
    ['elf', 'ELF executable', 'application/x-elf', 'elf', sig('\x7fELF')],
    // Java classes and universal Mach-O binaries share CAFEBABE; a class file's version is 45 or more
    ['class', 'Java class file', 'application/java-vm', 'class', function (h) { return h.slice(0, 4) === '\xca\xfe\xba\xbe' && h.charCodeAt(6) * 256 + h.charCodeAt(7) >= 45; }],
    ['macho', 'Mach-O executable', 'application/x-mach-binary', 'macho', function (h) { return ['\xfe\xed\xfa\xce', '\xfe\xed\xfa\xcf', '\xce\xfa\xed\xfe', '\xcf\xfa\xed\xfe', '\xca\xfe\xba\xbe'].indexOf(h.slice(0, 4)) >= 0; }],
    ['wasm', 'WebAssembly module', 'application/wasm', 'wasm', sig('\0asm')]
  ]);
  add('Text', 'text', [
    ['html', 'HTML page', 'text/html', 'html', txt(/^\s*(<!--[\s\S]*?-->\s*)*<(!doctype html|html|head|body|div|p|span|a|img|table|ul|ol|h[1-6]|form|section|article|style|script)[\s>\/]/i), 'html'],
    ['xml', 'XML document', 'application/xml', 'xml', txt(/^\s*<\?xml/)],
    ['pem', 'PEM key or certificate', 'application/x-pem-file', 'pem', txt(/^\s*-----BEGIN [A-Z0-9 ]+-----/)],
    ['json', 'JSON', 'application/json', 'json', function (h, t) { if (t == null || !/^\s*[\[{]/.test(t)) return false; try { JSON.parse(t); return true; } catch (e) { return false; } }],
    ['csv', 'CSV', 'text/csv', 'csv'],
    ['md', 'Markdown', 'text/markdown', 'md'],
    ['txt', 'Plain text', 'text/plain', 'txt', function (h, t) { return t != null; }]
  ]);
  add('Other', 'bin', [['bin', 'Binary data', 'application/octet-stream', 'bin', function () { return true; }]]);

  function latin1(b) { var s = ''; for (var i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192)); return s; }
  var TEXT_SCAN = 8 << 20; // larger files are not checked for being text
  function asText(b, fatal) { return new TextDecoder('utf-8', { fatal: !!fatal }).decode(b); }
  // mime: what the source declared (a data URI or the dropped file); it settles plain text and unknown binary
  function detect(b, mime) {
    var h = latin1(b.subarray(0, 4096)), tail = latin1(b.subarray(Math.max(0, b.length - 65536))), t = null;
    if (b.length <= TEXT_SCAN) { try { t = asText(b, true); } catch (e) { t = null; } }
    if (t != null && /[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f]/.test(t)) t = null; // control characters: binary
    for (var i = 0; i < TYPES.length; i++) {
      var ty = TYPES[i];
      if (!ty.test || !ty.test(h, t, tail)) continue;
      if (ty.id !== 'txt' && ty.id !== 'bin') return ty;
      var declared = TYPES.filter(function (x) { return x.mime === mime; })[0];
      return declared || ty;
    }
  }

  /* What a file name or declared MIME type claims, when the bytes say otherwise (invoice.pdf that is a program) */
  var ALIASES = { jpg: 'jpeg jpe jfif', tiff: 'tiff', heic: 'heif', midi: 'midi', mp4: 'm4v', ogg: 'oga opus', html: 'htm xhtml', txt: 'text log',
    md: 'markdown', pem: 'crt cer', ole: 'xls ppt msi msg', exe: 'dll sys scr ocx cpl efi', elf: 'so', macho: 'dylib', gz: 'tgz' };
  // Types that are the same container underneath (a .docx is a ZIP), or are all text, never conflict
  var FAMILY = { docx: 'zip', xlsx: 'zip', pptx: 'zip', epub: 'zip', apk: 'zip', jar: 'zip', m4a: 'mp4', mov: 'mp4', webm: 'mkv',
    svg: 'text', html: 'text', xml: 'text', pem: 'text', json: 'text', csv: 'text', md: 'text', txt: 'text', rtf: 'text', ps: 'text' };
  var BY_EXT = {};
  TYPES.forEach(function (t) { [t.ext].concat((ALIASES[t.id] || '').split(' ')).forEach(function (e) { if (e && !BY_EXT[e]) BY_EXT[e] = t; }); });
  function family(t) { return FAMILY[t.id] || t.id; }
  function claimed(name, mime, actual) {
    if (actual.id === 'bin') return null; // unknown bytes: nothing to compare with
    var m = /\.([a-z0-9]+)$/i.exec(name), byName = m && BY_EXT[m[1].toLowerCase()];
    var c = byName || TYPES.filter(function (x) { return x.mime === mime; })[0];
    return c && family(c) !== family(actual) ? (byName ? 'Named ' + name : 'Declared as ' + mime) + ' (' + c.label + '), but the bytes are ' + actual.label +
      '. Hiding a file\'s real type behind its name is a common malware trick: check it before you open it.' : null;
  }

  /* Bytes -> text in each format (Convert input to); every result reads back with the format it names */
  function h2(c) { return (c < 16 ? '0' : '') + c.toString(16); }
  function each(b, fn, sep) { return Array.prototype.map.call(b, fn).join(sep); }
  function be(id) { return function (b) { return CK.byteEncoders[id](b); }; } // encoders shared with the Encoder / Decoder
  var WRITE = {
    base64: function (b) { return CK.b64(b); },
    base32: be('base32'), base58: be('base58'), base62: be('base62'), ascii85: be('ascii85'), uuencode: be('uuencode'),
    hex: function (b) { return CK.toHex(b); },
    carray: function (b) { return 'unsigned char data[] = {' + each(b, function (x) { return '0x' + h2(x); }, ', ') + '};'; },
    hexdump: function (b) { return dump(b, Infinity); },
    binary: function (b) { return each(b, function (x) { return ('0000000' + x.toString(2)).slice(-8); }, ' '); },
    decimal: function (b) { return each(b, String, ' '); },
    octal: function (b) { return each(b, function (x) { return ('00' + x.toString(8)).slice(-3); }, ' '); },
    datauri: function (b, t) { return 'data:' + t.mime + ';base64,' + CK.b64(b); },
    escaped: function (b) { return "b'" + each(b, function (x) { return x === 10 ? '\\n' : x === 13 ? '\\r' : x === 9 ? '\\t' : x >= 32 && x < 127 && x !== 39 && x !== 92 ? String.fromCharCode(x) : '\\x' + h2(x); }, '') + "'"; },
    percent: function (b) { return each(b, function (x) { return /[A-Za-z0-9._~-]/.test(String.fromCharCode(x)) ? String.fromCharCode(x) : '%' + h2(x).toUpperCase(); }, ''); },
    qp: be('qp'),
    text: function (b) { try { return asText(b, true); } catch (e) { throw new Error('These bytes are not UTF-8 text'); } }
  };
  var CONVERT = FORMATS.slice(1).map(function (g) {
    var items = g.items.slice();
    if (g.group === 'Byte values') items.splice(1, 0, ['carray', 'C array (hexadecimal)']);
    return { group: g.group, items: items.map(function (it) { return it[0] === 'escaped' ? ['escaped', 'Escaped string (Python bytes)'] : it; }) };
  });

  var CONV_NAMES = {};
  CONVERT.forEach(function (g) { g.items.forEach(function (it) { CONV_NAMES[it[0]] = it[1]; }); });

  // Classic hexdump -C layout; the Hex dump input format reads it back
  var DUMP_MAX = 4096, HEX_VIEW_MAX = 256 << 10, TEXT_VIEW_MAX = 1 << 20;
  function dump(b, max) {
    var n = Math.min(b.length, max || DUMP_MAX), lines = [];
    for (var o = 0; o < n; o += 16) {
      var row = b.subarray(o, Math.min(o + 16, n)), hex = '', asc = '';
      for (var i = 0; i < 16; i++) {
        hex += (i < row.length ? (row[i] < 16 ? '0' : '') + row[i].toString(16) : '  ') + (i === 7 ? '  ' : ' ');
        if (i < row.length) asc += row[i] >= 32 && row[i] < 127 ? String.fromCharCode(row[i]) : '.';
      }
      lines.push(('0000000' + o.toString(16)).slice(-8) + '  ' + hex + ' |' + asc + '|');
    }
    return lines.join('\n') + (b.length > n ? '\n... ' + (b.length - n).toLocaleString() + ' more bytes: download the file to see them all' : '');
  }
  function duration(s) { if (!isFinite(s)) return ''; s = Math.round(s); return Math.floor(s / 60) + ':' + ('0' + s % 60).slice(-2); }

  var I_FILE = '<path d="M14 3v5h5M6 3h9l5 5v13H6z"/><path d="M9 13h6M9 17h4"/>';
  var I_IN = '<path d="M7 7 3 12l4 5M17 7l4 5-4 5M14 4l-4 16"/>';
  var I_EYE = '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/>';
  var I_UPLOAD = '<path d="M12 16V4M7 9l5-5 5 5M5 20h14"/>';
  var I_UNZIP = '<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v10h14V9M12 12v5M10 15l2 2 2-2"/>';
  var I_NEW = '<path d="M14 3h7v7M21 3l-9 9M19 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5"/>';
  var TEXT_MAX = 8 << 20; // a file this size or smaller is also shown as Base64 in the input panel
  var INTRO = 'Paste Base64, a data URI, hex, a hex dump, binary or other encoded bytes, or drop a file, to see the file it holds.';

  CK.registerTool('fileview', function (root, ctx) {
    var ui = CK.ui, el = CK.el, iconSvg = CK.iconSvg;

    root.appendChild(ui.head('File Viewer'));

    var cfg = ui.configPanel();
    var strip = ui.selStrip(I_FILE);
    strip.acts.appendChild(ui.iconBtn(CK.ui.IC.share, 'Share', doShare));
    strip.acts.appendChild(ui.iconBtn(CK.ui.IC.reset, 'Reset', doReset));
    cfg.appendChild(strip.strip);

    var grid = el('div', { class: 'cfg-grid' });
    var colL = el('div', { class: 'col2' }), colR = el('div', { class: 'col' });
    var fmtSel = ui.select(FORMATS, render, 'auto');
    var typeSel = ui.select([{ value: 'auto', label: 'Auto-detect' }].concat(ui.grouped(TYPES, function (t) { return t.group; }, function (t) { return [t.id, t.label]; })), render, 'auto');
    var viewSel = ui.select([['preview', 'Preview'], ['hex', 'Hex dump'], ['text', 'Text']], function () { if (bytes) show(); }, 'preview');
    var convSel = ui.select(CONVERT, null, 'hex'); convSel.classList.add('grow');
    var convRow = el('div', { class: 'inp-row' }), convBtn = el('button', { class: 'eb', title: 'Rewrite the input in the chosen format' }, 'Convert');
    convBtn.addEventListener('click', doConvert);
    convRow.appendChild(convSel); convRow.appendChild(convBtn);
    var nameInp = el('input', { class: 'inp', type: 'text' });
    nameInp.addEventListener('input', updateWarn);
    colL.appendChild(ui.field('Input format', fmtSel)); colL.appendChild(ui.field('File type', typeSel));
    colL.appendChild(ui.field('View', viewSel)); colL.appendChild(ui.field('Convert input to', convRow));
    colR.appendChild(ui.field('File name', nameInp));
    grid.appendChild(colL); grid.appendChild(colR);
    cfg.appendChild(grid);
    root.appendChild(cfg);

    var io = ui.ioRow();
    var inP = ui.textPanel({ title: 'INPUT', icon: I_IN, placeholder: 'Paste encoded data (Base64, data URI, hex, hex dump, binary, decimal, escaped string...), or drop, choose or paste a file here', actions: ['copy', 'paste', 'clear'], onInput: function () { big = null; hint = ''; schedule(); } });
    var picker = el('input', { type: 'file', style: 'display:none' });
    var inTb = inP.panel.querySelector('.tb');
    inTb.insertBefore(ui.iconBtn(I_UPLOAD, 'Choose file', function () { picker.click(); }), inTb.firstChild);
    inP.panel.appendChild(picker);

    var outP = el('div', { class: 'panel io-p' });
    var hdr = el('div', { class: 'panel-hdr', html: iconSvg(I_EYE, 12) + ' ' });
    hdr.appendChild(document.createTextNode('FILE'));
    var tb = el('span', { class: 'tb' });
    var zipBtn = ui.iconBtn(I_UNZIP, 'Decompress', doInflate), openBtn = ui.iconBtn(I_NEW, 'Open in new tab', doOpen), dlBtn = ui.iconBtn(CK.ui.IC.download, 'Download', doDownload);
    tb.appendChild(zipBtn); tb.appendChild(openBtn); tb.appendChild(dlBtn);
    hdr.appendChild(el('span', { class: 'fill' })); hdr.appendChild(tb);
    var warn = el('div', { class: 'fv-warn', role: 'alert' });
    var view = el('div', { class: 'fv-view' });
    outP.appendChild(hdr); outP.appendChild(warn); outP.appendChild(view);
    io.appendChild(inP.panel); io.appendChild(outP);
    root.appendChild(io);

    // big: a file too large to show as text; hint: the type its source declared; declared: the same for the bytes shown
    var big = null, hint = '', declared = '', bytes = null, type = null, url = null, face = null, gen = 0, timer = null, desc = '';

    function schedule() { clearTimeout(timer); timer = setTimeout(render, 250); }
    function clearView(cls) {
      gen++;
      if (url) { URL.revokeObjectURL(url); url = null; }
      if (face) { document.fonts.delete(face); face = null; }
      view.innerHTML = ''; view.className = 'fv-view' + (cls ? ' ' + cls : '');
    }
    function message(text) { var p = el('p', { class: 'fv-msg' }); p.textContent = text; view.appendChild(p); }
    function setBytes(b) {
      bytes = b; zipBtn.disabled = openBtn.disabled = dlBtn.disabled = !b;
      if (!b) updateWarn();
    }
    function updateWarn() {
      var w = bytes && typeSel.value === 'auto' ? claimed(nameInp.value.trim(), declared, type) : null;
      warn.textContent = w || ''; warn.classList.toggle('on', !!w);
    }
    function more(extra) { if (extra) ui.setSel(strip, type.label, type.ext.toUpperCase(), desc + ' · ' + extra); }

    function render() {
      clearTimeout(timer);
      var text = inP.ta.value, fmt = fmtSel.value, used = fmt, got;
      if (!big && !text.trim()) { clearView(); setBytes(null); message('The file appears here.'); ui.setSel(strip, 'File Viewer', '', INTRO); return; }
      try {
        if (big) { got = { bytes: big, mime: hint }; used = 'file'; }
        else { if (fmt === 'auto') used = guess(text); got = decode(text, used); got.mime = got.mime || hint; }
        if (!got.bytes.length) throw new Error('The input holds no bytes');
      } catch (e) {
        clearView(); setBytes(null); message(e.message);
        ui.setSel(strip, 'Cannot read the input', NAMES[used], e.message);
        return;
      }
      type = typeSel.value === 'auto' ? detect(got.bytes, got.mime) : T[typeSel.value];
      declared = got.mime;
      setBytes(got.bytes); updateWarn();
      nameInp.placeholder = 'file.' + type.ext;
      desc = type.mime + ' · ' + CK.fmtSize(bytes.length) + ' · ' + (used === 'file' ? 'from a local file' : 'read as ' + NAMES[used] + (fmt === 'auto' ? ' (detected)' : ''));
      ui.setSel(strip, type.label, type.ext.toUpperCase(), desc);
      show();
    }

    function show() {
      clearView();
      var g = gen, k = type.kind, mode = viewSel.value, n;
      url = URL.createObjectURL(new Blob([bytes], { type: type.mime }));
      function live(fn) { return function (e) { if (g === gen) fn(e); }; } // ignore events from a file no longer shown
      if (mode !== 'preview') {
        view.className = 'fv-view fv-doc';
        var max = mode === 'hex' ? HEX_VIEW_MAX : TEXT_VIEW_MAX;
        if (mode === 'text' && bytes.length > max) message('The first ' + CK.fmtSize(max) + ' as text. Download the file to see it all.');
        n = el('pre', { class: mode === 'hex' ? 'fv-dump' : '' });
        n.textContent = mode === 'hex' ? dump(bytes, max) : asText(bytes.subarray(0, max));
      } else if (k === 'image') {
        n = el('img', { alt: type.label, src: url });
        n.addEventListener('load', live(function () { more(n.naturalWidth + ' × ' + n.naturalHeight + ' px'); }));
        n.addEventListener('error', live(cannot));
      } else if (k === 'audio' || k === 'video') {
        n = el(k, { controls: '', src: url });
        n.addEventListener('loadedmetadata', live(function () { more((n.videoWidth ? n.videoWidth + ' × ' + n.videoHeight + ' px · ' : '') + duration(n.duration)); }));
        n.addEventListener('error', live(cannot));
      } else if (k === 'pdf') {
        view.className = 'fv-view fv-fill';
        n = el('iframe', { title: type.label, src: url });
      } else if (k === 'html') {
        view.className = 'fv-view fv-fill';
        // Rendered with scripts, forms and plugins off and an opaque origin; Open in new tab runs it sandboxed
        n = el('iframe', { title: type.label, sandbox: '' });
        n.srcdoc = asText(bytes);
      } else if (k === 'font' && typeof FontFace !== 'undefined') {
        n = el('div', { class: 'fv-font' });
        n.textContent = 'The quick brown fox jumps over the lazy dog\nABCDEFGHIJKLMNOPQRSTUVWXYZ\nabcdefghijklmnopqrstuvwxyz\n0123456789 & ! ? @ # % ( )';
        new FontFace('ck-fv-' + g, bytes).load().then(live(function (f) { face = f; document.fonts.add(f); n.style.fontFamily = f.family; }), live(cannot));
      } else {
        view.className = 'fv-view fv-doc';
        if (k !== 'text') message(type.label + ': no preview for this type. Download it or open it in a new tab. The first bytes:');
        n = el('pre', { class: k === 'text' ? '' : 'fv-dump' });
        n.textContent = k === 'text' ? asText(bytes) : dump(bytes);
      }
      view.appendChild(n);
    }
    function cannot() {
      var keep = url; url = null; // the file is still there for Download and Open in new tab
      clearView('fv-doc'); url = keep;
      message('This browser cannot show ' + type.label + ' files here. Download it or open it in a new tab. The first bytes:');
      var pre = el('pre', { class: 'fv-dump' }); pre.textContent = dump(bytes); view.appendChild(pre);
    }

    function fileName() { return nameInp.value.trim() || nameInp.placeholder; }
    function doDownload() { if (bytes) CK.download(bytes, fileName(), type.mime); }
    function doOpen() {
      if (!bytes) return;
      // Markup that can run script opens in the sandboxed preview page, never as this app
      if (type.kind === 'html') return CK.openSandboxed(asText(bytes));
      if (type.id === 'svg') return CK.openSandboxed('<!doctype html><meta charset="utf-8"><body style="margin:0">' + asText(bytes));
      var u = type.kind === 'text' ? URL.createObjectURL(new Blob([bytes], { type: 'text/plain;charset=utf-8' })) : url;
      if (!window.open(u, '_blank')) ctx.toast('Allow pop-ups to open the file in a new tab', 'warn');
      if (u !== url) setTimeout(function () { URL.revokeObjectURL(u); }, 60000);
    }

    // New bytes for the tool: shown as Base64 in the input (unless too large) and previewed
    function useBytes(b, name, mime) {
      hint = mime || ''; nameInp.value = name; fmtSel.value = 'base64';
      if (b.length > TEXT_MAX) { big = b; inP.ta.value = ''; } else { big = null; inP.ta.value = CK.b64(b); }
      render();
    }
    // Everything a Convert or Decompress replaces, for its Undo
    function snapshot() {
      var s = { v: inP.ta.value, f: fmtSel.value, n: nameInp.value, big: big, hint: hint };
      return function () { big = s.big; hint = s.hint; inP.ta.value = s.v; fmtSel.value = s.f; nameInp.value = s.n; render(); ctx.toast('Restored', 'success'); };
    }
    function loadFile(f) {
      if (!f) return;
      f.arrayBuffer().then(function (buf) { useBytes(new Uint8Array(buf), f.name, f.type); },
        function () { ctx.toast('Could not read the file (it may be too large for the browser)', 'error'); });
      picker.value = '';
    }
    picker.addEventListener('change', function () { loadFile(picker.files[0]); });
    function hasFiles(e) { return e.dataTransfer && [].indexOf.call(e.dataTransfer.types || [], 'Files') >= 0; }
    io.addEventListener('dragover', function (e) { if (hasFiles(e)) e.preventDefault(); });
    io.addEventListener('drop', function (e) { if (!hasFiles(e)) return; e.preventDefault(); loadFile(e.dataTransfer.files[0]); });
    // Ctrl+V of a copied image or file (a screenshot, say) loads it; pasted text goes into the input as usual
    io.addEventListener('paste', function (e) {
      var f = e.clipboardData && e.clipboardData.files && e.clipboardData.files[0];
      if (f) { e.preventDefault(); loadFile(f); }
    });

    function doConvert() {
      var to = convSel.value, label = CONV_NAMES[to], out;
      if (!bytes) { ctx.toast('Nothing to convert yet', 'warn'); return; }
      if (big) { ctx.toast('Files over 8 MB stay as a file: use Download', 'warn'); return; }
      if ((to === 'base58' || to === 'base62') && bytes.length > 65536) { ctx.toast(label + ' is too slow for more than 64 KB: pick another format', 'warn'); return; }
      try { out = WRITE[to](bytes, type); } catch (e) { ctx.toast(e.message, 'error'); return; }
      var undo = snapshot();
      big = null; hint = type.mime; inP.ta.value = out; fmtSel.value = to === 'carray' ? 'hex' : to; render();
      ctx.toast('Input rewritten as ' + label, 'success', { label: 'Undo', fn: undo });
    }

    function inflate(b, fmt) { return new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream(fmt))).arrayBuffer(); }
    // Gzip, then Zlib, then raw Deflate: the first that decodes becomes the file shown
    function doInflate() {
      if (!bytes) return;
      if (typeof DecompressionStream === 'undefined') { ctx.toast('This browser cannot decompress data', 'error'); return; }
      var src = bytes, fmts = [['gzip', 'Gzip'], ['deflate', 'Zlib'], ['deflate-raw', 'Deflate']], undo = snapshot();
      return (function next(i) {
        if (i === fmts.length) { ctx.toast('This is not Gzip, Zlib or Deflate data', 'error'); return; }
        return inflate(src, fmts[i][0]).then(function (buf) {
          if (bytes !== src) return; // the input changed meanwhile
          useBytes(new Uint8Array(buf), nameInp.value.trim().replace(/\.(tgz|gz|gzip|z|zz|zlib|deflate)$/i, function (x) { return /tgz/i.test(x) ? '.tar' : ''; }), '');
          ctx.toast(fmts[i][1] + ': ' + CK.fmtSize(src.length) + ' decompressed to ' + CK.fmtSize(buf.byteLength), 'success', { label: 'Undo', fn: undo });
        }, function () { return next(i + 1); });
      })(0);
    }

    function doShare() {
      if (big) { ctx.toast('Files over 8 MB are too large for a link', 'warn'); return; }
      CK.share('fileview', { f: fmtSel.value, t: typeSel.value, w: viewSel.value, n: nameInp.value, v: inP.ta.value });
    }
    function doReset() { big = null; hint = ''; inP.ta.value = ''; fmtSel.value = 'auto'; typeSel.value = 'auto'; viewSel.value = 'preview'; convSel.value = 'hex'; nameInp.value = ''; render(); }

    var st = CK.sharedState();
    if (st) {
      try {
        fmtSel.value = NAMES[st.f] ? st.f : 'auto'; typeSel.value = T[st.t] ? st.t : 'auto'; viewSel.value = st.w === 'hex' || st.w === 'text' ? st.w : 'preview';
        nameInp.value = st.n || ''; inP.ta.value = st.v || '';
      } catch (e) { }
    }
    render();
  });
})();
