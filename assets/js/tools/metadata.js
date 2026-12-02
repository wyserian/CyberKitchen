/*
   metadata.js - File Metadata
   Reads the metadata inside a file, edits its text fields and removes it:
   - JPEG, PNG, WebP and GIF images: EXIF (camera, dates, GPS location, embedded thumbnail), XMP, IPTC,
     comments, colour profile, and data hidden after the image
   - PDF: the document information and XMP
   - Word, Excel, PowerPoint and OpenDocument files: the document, application and custom properties
   - MP3: ID3 tags
   Every change is written back into the file, which is then read again, so the list always shows what
   the downloaded file holds. Nothing is uploaded.
*/
(function () {
  'use strict';
  var ENC = new TextEncoder(), cat = CK.cat, EMPTY = new Uint8Array(0);

  /* ---- Bytes and text ---- */
  function lat(b, a, z) {
    b = b.subarray(a || 0, z == null ? b.length : z);
    var s = ''; for (var i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192));
    return s;
  }
  function latBytes(s) { var o = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) o[i] = s.charCodeAt(i) & 255; return o; }
  function text(b) { try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch (e) { return lat(b); } } // UTF-8, else Latin-1
  function cstr(b) { var z = b.indexOf(0); return text(z < 0 ? b : b.subarray(0, z)).trim(); }
  function utf16(b, le) { return new TextDecoder(le ? 'utf-16le' : 'utf-16be').decode(b).replace(/^﻿/, ''); }
  function u16(s, le) { var o = u16le(s); if (!le) for (var i = 0; i < o.length; i += 2) { var x = o[i]; o[i] = o[i + 1]; o[i + 1] = x; } return o; }
  function u16le(s) { var o = new Uint8Array(s.length * 2); for (var i = 0; i < s.length; i++) { o[2 * i] = s.charCodeAt(i) & 255; o[2 * i + 1] = s.charCodeAt(i) >> 8; } return o; }
  function rd16(b, o, le) { return le ? b[o] | b[o + 1] << 8 : b[o] << 8 | b[o + 1]; }
  function rd32(b, o, le) { return (le ? b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24 : b[o] << 24 | b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3]) >>> 0; }
  function w16(n, le) { return le ? [n & 255, n >> 8 & 255] : [n >> 8 & 255, n & 255]; }
  function w32(n, le) { var a = [n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255]; return le ? a.reverse() : a; }
  function hex4(n) { return ('000' + n.toString(16).toUpperCase()).slice(-4); }
  function round(v) { return Math.round(v * 10000) / 10000; }
  function inflate(b, fmt) { return new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream(fmt || 'deflate'))).arrayBuffer().then(function (x) { return new Uint8Array(x); }); }
  function xmlEsc(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function xmlUnesc(s) {
    return s.replace(/&#x([0-9a-f]+);/gi, function (m, h) { return String.fromCodePoint(parseInt(h, 16)); }).replace(/&#(\d+);/g, function (m, d) { return String.fromCodePoint(+d); })
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
  }
  var CRC_T = (function () { var t = new Int32Array(256); for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c; } return t; })();
  function crc32(b) { var c = -1; for (var i = 0; i < b.length; i++) c = CRC_T[(c ^ b[i]) & 255] ^ (c >>> 8); return (c ^ -1) >>> 0; }

  // Rows and groups shown in the list. A row with a ref can be removed; editable rows hold text.
  function rw(label, value, ref, editable) { return { label: label, value: value == null ? '' : String(value), ref: ref, editable: !!(ref && editable) }; }
  function grp(title, rows, ref, note) { return { title: title, rows: rows, ref: ref, note: note }; }

  /* ---- XMP: name and value pairs; a name found once can be edited or removed inside the packet ---- */
  var XMP_LABELS = { 'dc:title': 'Title', 'dc:creator': 'Creator', 'dc:description': 'Description', 'dc:rights': 'Copyright', 'dc:subject': 'Keywords',
    'xmp:CreatorTool': 'Created with', 'xmp:CreateDate': 'Created', 'xmp:ModifyDate': 'Modified', 'xmp:MetadataDate': 'Metadata date',
    'tiff:Make': 'Camera make', 'tiff:Model': 'Camera model', 'exif:GPSLatitude': 'GPS latitude', 'exif:GPSLongitude': 'GPS longitude',
    'xmpMM:DocumentID': 'Document ID', 'xmpMM:InstanceID': 'Instance ID', 'xmpMM:OriginalDocumentID': 'Original document ID', 'pdf:Producer': 'PDF producer', 'pdf:Keywords': 'Keywords' };
  // Each property with its span (at) and the span of its value or list body (val), so it can be rewritten in place
  function xmpProps(x) {
    var out = [], m, re = /\s([\w-]+:[\w-]+)\s*=\s*"([^"]*)"/g;
    while ((m = re.exec(x))) out.push({ k: m[1], v: [xmlUnesc(m[2])], at: [m.index, re.lastIndex], val: [re.lastIndex - 1 - m[2].length, re.lastIndex - 1] });
    re = /<([\w-]+:[\w-]+)(?:\s[^>]*)?>([^<]+)<\/\1\s*>/g;
    while ((m = re.exec(x))) { var vz = m.index + m[0].lastIndexOf('</'); out.push({ k: m[1], v: [xmlUnesc(m[2])], at: [m.index, re.lastIndex], val: [vz - m[2].length, vz] }); }
    re = /<([\w-]+:[\w-]+)(?:\s[^>]*)?>\s*<rdf:(Alt|Seq|Bag)>([\s\S]*?)<\/rdf:\2>\s*<\/\1\s*>/g;
    while ((m = re.exec(x))) {
      var vals = [], li = /<rdf:li([^>]*)>([^<]*)<\/rdf:li>/g, l, attrs = null, bz = m.index + m[0].lastIndexOf('</rdf:' + m[2]);
      while ((l = li.exec(m[3]))) { if (attrs == null) attrs = l[1]; vals.push(xmlUnesc(l[2])); }
      out.push({ k: m[1], v: vals, at: [m.index, re.lastIndex], val: [bz - m[3].length, bz], list: m[2], li: attrs || '' });
    }
    return out.filter(function (p) { return !/^(xmlns|rdf|x|xml):|^xmlns$/.test(p.k) && p.v.some(function (v) { return v.trim(); }); });
  }
  // base: where the packet lives in the file, so its rows can change it; without it the rows are read only
  function xmpRows(x, base) {
    var by = {}, order = [];
    xmpProps(x).forEach(function (p) { if (!by[p.k]) { by[p.k] = []; order.push(p.k); } by[p.k].push(p); });
    return order.map(function (k) {
      var vals = [];
      by[k].forEach(function (p) { p.v.forEach(function (v) { v = v.trim(); if (v && vals.indexOf(v) < 0) vals.push(v); }); });
      return rw(XMP_LABELS[k] ? XMP_LABELS[k] + ' (' + k + ')' : k, vals.join('; '), base && Object.assign({ src: 'xmp', key: k, xml: x }, base), by[k].length === 1);
    });
  }
  // The packet with one property set to value (a list takes "a; b" as items), or removed when value is empty
  function xmpSet(x, key, value) {
    xmpProps(x).filter(function (p) { return p.k === key; }).sort(function (a, b) { return b.at[0] - a.at[0]; }).forEach(function (p) {
      var put = !value ? null : !p.list ? xmlEsc(value) : (p.list === 'Alt' ? [value] : value.split(/\s*;\s*/).filter(Boolean))
        .map(function (v) { return '<rdf:li' + p.li + '>' + xmlEsc(v) + '</rdf:li>'; }).join('');
      x = put == null ? x.slice(0, p.at[0]) + x.slice(p.at[1]) : x.slice(0, p.val[0]) + put + x.slice(p.val[1]);
    });
    return x;
  }
  function xmpOut(op) { return ENC.encode(xmpSet(op.ref.xml, op.ref.key, op.kind === 'set' ? op.value : '')); }

  /* ---- EXIF (a small TIFF file: IFD0 with Exif, GPS and Interop sub-IFDs, and IFD1 for the thumbnail) ---- */
  var TYPE_SIZE = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];
  var SUB_IFD = { 0x8769: 'exif', 0x8825: 'gps', 0xA005: 'interop' };
  var DROP_TAGS = { 0x0111: 1, 0x0117: 1, 0x0144: 1, 0x0145: 1 }; // image data offsets: they point outside the EXIF block
  var XP = { 0x9C9B: 1, 0x9C9C: 1, 0x9C9D: 1, 0x9C9E: 1, 0x9C9F: 1 }; // Windows title, comment, author, keywords, subject (UTF-16)
  var TAGS = {
    0x010E: 'Description', 0x010F: 'Camera make', 0x0110: 'Camera model', 0x0112: 'Orientation', 0x011A: 'Horizontal resolution', 0x011B: 'Vertical resolution',
    0x0128: 'Resolution unit', 0x0131: 'Software', 0x0132: 'Date modified', 0x013B: 'Artist', 0x013C: 'Host computer', 0x0213: 'Chroma positioning',
    0x8298: 'Copyright', 0x9C9B: 'Title (Windows)', 0x9C9C: 'Comment (Windows)', 0x9C9D: 'Author (Windows)', 0x9C9E: 'Keywords (Windows)', 0x9C9F: 'Subject (Windows)',
    0x4746: 'Rating', 0x829A: 'Exposure time', 0x829D: 'F-number', 0x8822: 'Exposure program', 0x8827: 'ISO speed', 0x8830: 'Sensitivity type',
    0x9000: 'EXIF version', 0x9003: 'Date taken', 0x9004: 'Date digitised', 0x9010: 'Time zone', 0x9011: 'Time zone (taken)', 0x9012: 'Time zone (digitised)',
    0x9101: 'Components', 0x9201: 'Shutter speed', 0x9202: 'Aperture', 0x9203: 'Brightness', 0x9204: 'Exposure bias', 0x9205: 'Maximum aperture',
    0x9207: 'Metering mode', 0x9208: 'Light source', 0x9209: 'Flash', 0x920A: 'Focal length', 0x9214: 'Subject area', 0x927C: 'Maker note (camera specific)',
    0x9286: 'User comment', 0x9290: 'Sub-second time', 0x9291: 'Sub-second time (taken)', 0x9292: 'Sub-second time (digitised)', 0xA000: 'FlashPix version',
    0xA001: 'Color space', 0xA002: 'Image width', 0xA003: 'Image height', 0xA217: 'Sensing method', 0xA300: 'File source', 0xA301: 'Scene type',
    0xA401: 'Custom rendered', 0xA402: 'Exposure mode', 0xA403: 'White balance', 0xA404: 'Digital zoom', 0xA405: 'Focal length (35 mm)',
    0xA406: 'Scene capture type', 0xA420: 'Unique image ID', 0xA430: 'Camera owner', 0xA431: 'Camera serial number', 0xA432: 'Lens specification',
    0xA433: 'Lens make', 0xA434: 'Lens model', 0xA435: 'Lens serial number'
  };
  var GPS_TAGS = { 0: 'GPS version', 1: 'Latitude reference', 2: 'Latitude', 3: 'Longitude reference', 4: 'Longitude', 5: 'Altitude reference', 6: 'Altitude',
    7: 'Time (UTC)', 8: 'Satellites', 9: 'Receiver status', 10: 'Measure mode', 11: 'Precision (DOP)', 12: 'Speed unit', 13: 'Speed', 14: 'Track reference', 15: 'Track',
    16: 'Direction reference', 17: 'Direction', 18: 'Map datum', 23: 'Bearing reference', 24: 'Bearing', 27: 'Positioning method', 29: 'Date (UTC)', 31: 'Horizontal error' };
  var ORIENT = { 1: 'Normal', 2: 'Mirrored', 3: 'Rotated 180°', 4: 'Mirrored and rotated 180°', 5: 'Mirrored and rotated 90° anticlockwise',
    6: 'Rotated 90° clockwise', 7: 'Mirrored and rotated 90° clockwise', 8: 'Rotated 90° anticlockwise' };
  // Fields that can be added: [key, tag, IFD, label]
  var EXIF_ADD = [[0x010E, 'ifd0'], [0x013B, 'ifd0'], [0x8298, 'ifd0'], [0x9C9B, 'ifd0'], [0x9C9E, 'ifd0'], [0x9C9C, 'ifd0'], [0x9C9F, 'ifd0'],
    [0x010F, 'ifd0'], [0x0110, 'ifd0'], [0x0131, 'ifd0'], [0x9003, 'exif'], [0x9286, 'exif']].map(function (a) { return { key: 'exif:' + a[0], tag: a[0], ifd: a[1], label: TAGS[a[0]] + ' (EXIF)' }; });
  var EXIF_BY_KEY = {}; EXIF_ADD.forEach(function (a) { EXIF_BY_KEY[a.key] = a; });

  function emptyTiff() { return { le: false, ifds: { ifd0: [], exif: [], gps: [], interop: [], ifd1: [] }, thumb: null }; }
  function cloneTiff(t) { var c = emptyTiff(); c.le = t.le; c.thumb = t.thumb; Object.keys(c.ifds).forEach(function (n) { c.ifds[n] = t.ifds[n].slice(); }); return c; }
  function readTiff(b) {
    var le = b[0] === 0x49;
    if (!((b[0] === 0x49 && b[1] === 0x49) || (b[0] === 0x4D && b[1] === 0x4D)) || rd16(b, 2, le) !== 42) throw new Error('Not EXIF data');
    var t = emptyTiff(), seen = {};
    t.le = le;
    function ifd(off, name) {
      if (!off || off + 2 > b.length || seen[off]) return 0;
      seen[off] = 1;
      var n = Math.min(rd16(b, off, le), Math.floor((b.length - off - 2) / 12)), tOff = 0, tLen = 0;
      for (var i = 0; i < n; i++) {
        var e = off + 2 + i * 12, tag = rd16(b, e, le), type = rd16(b, e + 2, le), count = rd32(b, e + 4, le);
        if (SUB_IFD[tag] && name !== 'gps') { ifd(rd32(b, e + 8, le), SUB_IFD[tag]); continue; }
        if (name === 'ifd1' && tag === 0x0201) { tOff = rd32(b, e + 8, le); continue; }
        if (name === 'ifd1' && tag === 0x0202) { tLen = rd32(b, e + 8, le); continue; }
        if (DROP_TAGS[tag] && name !== 'gps') continue;
        var size = (TYPE_SIZE[type] || 0) * count, at = size <= 4 ? e + 8 : rd32(b, e + 8, le);
        if (!TYPE_SIZE[type] || at + size > b.length) continue; // damaged entry
        t.ifds[name].push({ tag: tag, type: type, count: count, raw: b.slice(at, at + size) });
      }
      if (tOff && tLen && tOff + tLen <= b.length) t.thumb = b.slice(tOff, tOff + tLen);
      return off + 6 + n * 12 <= b.length ? rd32(b, off + 2 + n * 12, le) : 0;
    }
    ifd(ifd(rd32(b, 4, le), 'ifd0'), 'ifd1');
    return t;
  }
  // Lays the IFDs out again (pointers and value offsets recomputed); null when nothing is left
  function writeTiff(t) {
    var le = t.le, L = {}, at = {}, pos = 8, ORDER = ['ifd0', 'exif', 'gps', 'interop', 'ifd1'];
    ORDER.forEach(function (n) { L[n] = t.ifds[n].map(function (e) { return { tag: e.tag, type: e.type, count: e.count, raw: e.raw }; }); });
    if (!L.exif.length) L.interop = []; // the interoperability IFD hangs off the Exif IFD
    if (L.interop.length) L.exif.push({ tag: 0xA005, type: 4, count: 1, ptr: 'interop' });
    if (L.exif.length) L.ifd0.push({ tag: 0x8769, type: 4, count: 1, ptr: 'exif' });
    if (L.gps.length) L.ifd0.push({ tag: 0x8825, type: 4, count: 1, ptr: 'gps' });
    if (t.thumb) {
      if (!L.ifd1.some(function (e) { return e.tag === 0x0103; })) L.ifd1.push({ tag: 0x0103, type: 3, count: 1, raw: new Uint8Array(w16(6, le)) });
      L.ifd1.push({ tag: 0x0201, type: 4, count: 1, ptr: 'thumb' }, { tag: 0x0202, type: 4, count: 1, raw: new Uint8Array(w32(t.thumb.length, le)) });
    } else L.ifd1 = []; // an IFD1 without its thumbnail serves no purpose
    var use = ORDER.filter(function (n) { return L[n].length; });
    if (!use.length) return null;
    if (use[0] !== 'ifd0') use.unshift('ifd0');
    use.forEach(function (n) {
      L[n].sort(function (a, b) { return a.tag - b.tag; });
      at[n] = pos; pos += 6 + L[n].length * 12;
      L[n].forEach(function (e) { if (e.raw && e.raw.length > 4) { e.off = pos; pos += e.raw.length + (e.raw.length & 1); } });
    });
    if (t.thumb) { at.thumb = pos; pos += t.thumb.length; }
    var out = new Uint8Array(pos);
    out.set(le ? [0x49, 0x49] : [0x4D, 0x4D]); out.set(w16(42, le), 2); out.set(w32(8, le), 4);
    use.forEach(function (n) {
      var o = at[n], rows = L[n];
      out.set(w16(rows.length, le), o);
      rows.forEach(function (e, i) {
        var p = o + 2 + i * 12;
        out.set(w16(e.tag, le), p); out.set(w16(e.type, le), p + 2); out.set(w32(e.count, le), p + 4);
        if (e.ptr) out.set(w32(at[e.ptr], le), p + 8);
        else if (e.raw.length > 4) { out.set(w32(e.off, le), p + 8); out.set(e.raw, e.off); }
        else out.set(e.raw, p + 8);
      });
      out.set(w32(n === 'ifd0' && at.ifd1 ? at.ifd1 : 0, le), o + 2 + rows.length * 12);
    });
    if (t.thumb) out.set(t.thumb, at.thumb);
    return out;
  }
  function exifNums(e, le) {
    var b = e.raw, n = Math.min(e.count, 64), out = [], s = TYPE_SIZE[e.type], dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    for (var i = 0; i < n && (i + 1) * s <= b.length; i++) {
      var o = i * s;
      switch (e.type) {
        case 1: case 7: out.push(b[o]); break;
        case 6: out.push(dv.getInt8(o)); break;
        case 3: out.push(dv.getUint16(o, le)); break;
        case 8: out.push(dv.getInt16(o, le)); break;
        case 4: out.push(dv.getUint32(o, le)); break;
        case 9: out.push(dv.getInt32(o, le)); break;
        case 5: { var d = dv.getUint32(o + 4, le); out.push(d ? dv.getUint32(o, le) / d : 0); break; }
        case 10: { var d2 = dv.getInt32(o + 4, le); out.push(d2 ? dv.getInt32(o, le) / d2 : 0); break; }
        case 11: out.push(dv.getFloat32(o, le)); break;
        case 12: out.push(dv.getFloat64(o, le)); break;
      }
    }
    return out;
  }
  function userComment(b, le) {
    var code = lat(b, 0, 8).replace(/\0+$/, ''), body = b.subarray(8);
    return (code === 'UNICODE' ? utf16(body, le) : text(body)).replace(/\0+$/, '').trim();
  }
  function exifText(e, le) {
    var tag = e.tag, v;
    if (e.type === 2) return cstr(e.raw);
    if (XP[tag]) return utf16(e.raw, true).replace(/\0+$/, '');
    if (tag === 0x9286) return userComment(e.raw, le);
    if (e.type === 7) return e.raw.length <= 8 && /^[\x20-\x7e]*$/.test(lat(e.raw)) ? lat(e.raw) : CK.fmtSize(e.raw.length) + ' of data';
    v = exifNums(e, le);
    if (!v.length) return '';
    if (tag === 0x0112) return ORIENT[v[0]] || String(v[0]);
    if (tag === 0x829A) return v[0] > 0 && v[0] < 1 ? '1/' + Math.round(1 / v[0]) + ' s' : round(v[0]) + ' s';
    if (tag === 0x829D) return 'f/' + round(v[0]);
    if (tag === 0x920A || tag === 0xA405) return round(v[0]) + ' mm';
    if (tag === 0x9209) return v[0] & 1 ? 'Fired' : 'Did not fire';
    return (v.length > 16 ? v.slice(0, 16).map(round).join(', ') + ' ... (' + e.count + ' values)' : v.map(round).join(', '));
  }
  function dms(v) { return Math.floor(v[0]) + '° ' + Math.floor(v[1] || 0) + "' " + round(v[2] || 0) + '"'; }
  function gpsText(e, le) {
    if (e.type === 2) return cstr(e.raw);
    if (e.tag === 27) return userComment(e.raw, le);
    var v = exifNums(e, le);
    if (e.tag === 2 || e.tag === 4) return dms(v);
    if (e.tag === 6) return round(v[0]) + ' m';
    if (e.tag === 7) return v.map(function (x) { return ('0' + Math.floor(x)).slice(-2); }).join(':');
    if (e.tag === 0 || e.tag === 5) return v.join(e.tag ? '' : '.');
    return v.map(round).join(', ');
  }
  function gpsPosition(list, le) {
    function get(tag) { return list.filter(function (e) { return e.tag === tag; })[0]; }
    function deg(tag, refTag, neg) {
      var e = get(tag), r = get(refTag); if (!e) return null;
      var v = exifNums(e, le), d = v[0] + (v[1] || 0) / 60 + (v[2] || 0) / 3600;
      return r && cstr(r.raw).toUpperCase() === neg ? -d : d;
    }
    var la = deg(2, 1, 'S'), lo = deg(4, 3, 'W');
    return la == null || lo == null ? '' : la.toFixed(6) + ', ' + lo.toFixed(6);
  }
  function exifGroups(t) {
    var le = t.le, rows = [], groups = [];
    ['ifd0', 'exif'].forEach(function (n) {
      t.ifds[n].forEach(function (e) {
        rows.push(rw(TAGS[e.tag] || 'Tag 0x' + hex4(e.tag), exifText(e, le), { src: 'exif', ifd: n, tag: e.tag }, e.type === 2 || XP[e.tag] || e.tag === 0x9286 || numField(e)));
      });
    });
    if (rows.length) groups.push(grp('EXIF', rows, { src: 'exif', grp: 'all' }));
    if (t.ifds.gps.length) {
      var pos = gpsPosition(t.ifds.gps, le), g = pos ? [rw('Position', pos)] : [];
      t.ifds.gps.forEach(function (e) { g.push(rw(GPS_TAGS[e.tag] || 'GPS tag ' + e.tag, gpsText(e, le))); });
      groups.push(grp('GPS location (EXIF)', g, { src: 'exif', grp: 'gps' }, 'Where the photo was taken'));
    }
    if (t.thumb) groups.push(grp('Embedded thumbnail (EXIF)', [rw('Thumbnail', (t.thumb[0] === 0xFF && t.thumb[1] === 0xD8 ? 'JPEG image, ' : '') + CK.fmtSize(t.thumb.length))],
      { src: 'exif', grp: 'thumb' }, 'A small copy of the image, often left unchanged by later edits'));
    return groups;
  }
  // A single number shown as it is stored (not as a phrase such as "f/2.8"), so it can be typed back
  var PHRASED = { 0x0112: 1, 0x829A: 1, 0x829D: 1, 0x920A: 1, 0xA405: 1, 0x9209: 1 };
  function numField(e) { return e.count === 1 && [3, 4, 5, 8, 9, 10, 11, 12].indexOf(e.type) >= 0 && !PHRASED[e.tag]; }
  var NUM_RANGE = { 3: [0, 65535], 4: [0, 4294967295], 5: [0, 4294967295], 8: [-32768, 32767], 9: [-2147483648, 2147483647], 10: [-2147483648, 2147483647] };
  function exifValue(tag, type, v, le) { // type: the numeric type of the field being replaced, if any
    if (XP[tag]) { var x = u16le(v + '\0'); return { type: 1, count: x.length, raw: x }; }
    if (tag === 0x9286) { var c = /^[\x00-\x7f]*$/.test(v) ? cat(latBytes('ASCII\0\0\0'), latBytes(v)) : cat(latBytes('UNICODE\0'), u16(v, le)); return { type: 7, count: c.length, raw: c }; }
    if (type) {
      var n = Number(v), rg = NUM_RANGE[type], d = 1;
      if (!/\S/.test(v) || !isFinite(n)) throw new Error('Type a number');
      if (type > 10) { var f = new DataView(new ArrayBuffer(type === 11 ? 4 : 8)); f['setFloat' + (type === 11 ? 32 : 64)](0, n, le); return { type: type, count: 1, raw: new Uint8Array(f.buffer) }; }
      if (type === 5 || type === 10) while (Math.round(n * d) !== n * d && d < 1e6) d *= 10;
      var k = Math.round(n * d);
      if (k < rg[0] || k > rg[1] || (d === 1 && k !== n)) throw new Error('Type a ' + (type === 5 || type === 10 ? '' : 'whole ') + 'number' + (rg[0] ? '' : ' of 0 or more'));
      var raw = type === 3 || type === 8 ? w16(k & 0xFFFF, le) : type === 4 || type === 9 ? w32(k >>> 0, le) : w32(k >>> 0, le).concat(w32(d, le));
      return { type: type, count: 1, raw: new Uint8Array(raw) };
    }
    var a = cat(ENC.encode(v), [0]);
    return { type: 2, count: a.length, raw: a };
  }
  // Applies a change to an EXIF model (mutates it)
  function exifApply(t, op) {
    var r = op.ref || {};
    if (op.kind === 'clean' || (op.kind === 'group' && r.grp === 'all')) {
      var keep = op.kind === 'clean' && op.keepOrient ? t.ifds.ifd0.filter(function (e) { return e.tag === 0x0112; }) : [];
      t.ifds = emptyTiff().ifds; t.ifds.ifd0 = keep; t.thumb = null;
    } else if (op.kind === 'group' && r.grp === 'gps') t.ifds.gps = [];
    else if (op.kind === 'group' && r.grp === 'thumb') { t.ifds.ifd1 = []; t.thumb = null; }
    else {
      var d = op.kind === 'add' ? EXIF_BY_KEY[op.key] : r, old = t.ifds[d.ifd].filter(function (e) { return e.tag === d.tag; })[0];
      var nv = op.kind !== 'remove' && op.value ? exifValue(d.tag, old && numField(old) ? old.type : 0, op.value, t.le) : null;
      t.ifds[d.ifd] = t.ifds[d.ifd].filter(function (e) { return e.tag !== d.tag; });
      if (nv) t.ifds[d.ifd].push({ tag: d.tag, type: nv.type, count: nv.count, raw: nv.raw });
    }
  }
  function touchesExif(op) { return (op.ref && op.ref.src === 'exif') || (op.kind === 'add' && EXIF_BY_KEY[op.key]); }

  /* ---- ICC colour profile: its description ---- */
  function iccInfo(p) {
    var name = '';
    try {
      for (var i = 0, n = rd32(p, 128); i < n; i++) {
        var o = 132 + i * 12; if (lat(p, o, o + 4) !== 'desc') continue;
        var at = rd32(p, o + 4), ty = lat(p, at, at + 4);
        if (ty === 'desc') name = cstr(p.subarray(at + 12, at + 12 + rd32(p, at + 8)));
        else if (ty === 'mluc') { var len = rd32(p, at + 20), off = rd32(p, at + 24); name = utf16(p.subarray(at + off, at + off + len), false).replace(/\0+$/, ''); }
      }
    } catch (e) { /* damaged profile: size only */ }
    return (name ? name + ', ' : '') + CK.fmtSize(p.length);
  }

  /* ---- IPTC (inside the Photoshop APP13 segment of a JPEG) ---- */
  var IPTC = { 5: 'Title', 25: 'Keywords', 40: 'Special instructions', 55: 'Date created', 60: 'Time created', 80: 'Author', 85: 'Author title', 90: 'City',
    92: 'Sub-location', 95: 'State or province', 100: 'Country code', 101: 'Country', 103: 'Job identifier', 105: 'Headline', 110: 'Credit', 115: 'Source',
    116: 'Copyright notice', 118: 'Contact', 120: 'Caption', 122: 'Caption writer' };
  function iptcRows(d) {
    var s = lat(d), p = s.indexOf('8BIM'), vals = {}, order = [], res = 0;
    while (p >= 0 && p + 12 <= d.length && s.substr(p, 4) === '8BIM') {
      var id = rd16(d, p + 4), q = p + 6 + ((d[p + 6] + 2) & ~1), size = rd32(d, q), x = d.subarray(q + 4, q + 4 + size);
      res++;
      if (id === 0x0404) {
        for (var i = 0; i + 5 <= x.length && x[i] === 0x1C;) {
          var len = rd16(x, i + 3), k = IPTC[x[i + 2]] || 'Dataset ' + x[i + 1] + ':' + x[i + 2];
          if (x[i + 1] === 2 && x[i + 2]) { if (!vals[k]) { vals[k] = []; order.push(k); } vals[k].push(text(x.subarray(i + 5, i + 5 + len))); }
          i += 5 + len;
        }
      }
      p = q + 4 + size + (size & 1);
    }
    var rows = order.map(function (k) { return rw(k, vals[k].join('; ')); });
    if (!rows.length || res > 1) rows.push(rw('Photoshop data', res + (res === 1 ? ' resource, ' : ' resources, ') + CK.fmtSize(d.length)));
    return rows;
  }

  /* ---- JPEG ---- */
  var XMP_NS = 'http://ns.adobe.com/xap/1.0/\0', XMPX_NS = 'http://ns.adobe.com/xmp/extension/\0';
  function jpegKind(m, d) {
    var h = lat(d, 0, 36);
    if (m === 0xE1 && h.indexOf('Exif\0') === 0) return 'exif';
    if (m === 0xE1 && h.indexOf(XMP_NS) === 0) return 'xmp';
    if (m === 0xE1 && h.indexOf(XMPX_NS) === 0) return 'xmpx';
    if (m === 0xE2 && h.indexOf('ICC_PROFILE\0') === 0) return 'icc';
    if (m === 0xE0 && h.indexOf('JFIF\0') === 0) return 'jfif';
    if (m === 0xEE && h.indexOf('Adobe') === 0) return 'adobe'; // colour transform: needed to decode the image
    if (m === 0xED) return 'iptc';
    if (m === 0xFE) return 'com';
    return m >= 0xE0 && m <= 0xEF ? 'app' : 'core';
  }
  // Where the image ends (EOI), from the start of the scans: 0xFF in scan data is always followed by 00 or a restart marker
  function jpegEnd(r) {
    for (var i = 0; i < r.length - 1;) {
      if (r[i] !== 0xFF) { i++; continue; }
      var m = r[i + 1];
      if (m === 0xD9) return i + 2;
      if (m === 0x00 || m === 0xFF || (m >= 0xD0 && m <= 0xD7)) { i += m === 0xFF ? 1 : 2; continue; }
      i += 2 + (r[i + 2] << 8 | r[i + 3]); // a segment between scans (SOS, DHT...)
    }
    return r.length;
  }
  function trailing(t) {
    var h = lat(t, 0, 16);
    return (h.indexOf('\xff\xd8') === 0 ? 'Another JPEG image, ' : h.indexOf('ftyp') === 4 ? 'A video (motion photo), ' : '') + CK.fmtSize(t.length);
  }
  function parseJpeg(b) {
    var segs = [], p = 2, rest = null;
    while (p + 1 < b.length) {
      if (b[p] !== 0xFF) throw new Error('This JPEG is damaged (no marker at byte ' + p + ')');
      var m = b[p + 1];
      if (m === 0xFF) { p++; continue; }
      if (m === 0xDA || m === 0xD9) { rest = b.subarray(p); break; }
      if ((m >= 0xD0 && m <= 0xD7) || m === 0x01) { segs.push({ m: m, d: EMPTY, bare: true, kind: 'core' }); p += 2; continue; }
      var d = b.subarray(p + 4, p + 2 + (b[p + 2] << 8 | b[p + 3]));
      segs.push({ m: m, d: d, kind: jpegKind(m, d) }); p += 2 + (b[p + 2] << 8 | b[p + 3]);
    }
    if (!rest) throw new Error('This JPEG is damaged (no image data)');
    var end = jpegEnd(rest), tail = rest.subarray(end), groups = [], notes = [], tiff = null;
    rest = rest.subarray(0, end);
    var of = function (k) { return segs.filter(function (s) { return s.kind === k; }); };
    var exifSeg = of('exif')[0];
    if (exifSeg) {
      try { tiff = readTiff(exifSeg.d.subarray(6)); groups = groups.concat(exifGroups(tiff)); }
      catch (e) { groups.push(grp('EXIF', [rw('EXIF block', 'Damaged, ' + CK.fmtSize(exifSeg.d.length), { src: 'seg', seg: exifSeg })])); }
    }
    if (of('xmp').length) {
      var xr = [];
      of('xmp').forEach(function (s) { xr = xr.concat(xmpRows(text(s.d.subarray(XMP_NS.length)), { seg: s })); });
      if (of('xmpx').length) xr.push(rw('Extended XMP', of('xmpx').length + ' more segments'));
      groups.push(grp('XMP', xr, { src: 'kinds', kinds: ['xmp', 'xmpx'] }));
    }
    of('iptc').forEach(function (s) { groups.push(grp('IPTC and Photoshop data', iptcRows(s.d), { src: 'seg', seg: s })); });
    var coms = of('com');
    if (coms.length) groups.push(grp('Comment', coms.map(function (s) { return rw('Comment', text(s.d), { src: 'com', seg: s }, true); })));
    if (of('icc').length) groups.push(grp('Color profile', [rw('Color profile', iccInfo(cat.apply(null, of('icc').map(function (s) { return s.d.subarray(14); }))))],
      { src: 'kinds', kinds: ['icc'] }, 'Keeps colors accurate'));
    var apps = of('app');
    if (apps.length) groups.push(grp('Other embedded data', apps.map(function (s) {
      var id = cstr(s.d.subarray(0, 32)).replace(/[^\x20-\x7e]/g, '').slice(0, 24);
      return rw('APP' + (s.m - 0xE0) + ' segment', (id ? id + ', ' : '') + CK.fmtSize(s.d.length), { src: 'seg', seg: s });
    })));
    if (tail.length) groups.push(grp('Data after the image', [rw('Hidden data', trailing(tail), { src: 'tail' })]));
    return {
      label: 'JPEG image', groups: groups, notes: notes, adds: EXIF_ADD.concat([{ key: 'com', label: 'Comment' }]),
      apply: function (op) {
        var list = segs.slice(), t = tiff ? cloneTiff(tiff) : null, tl = tail, r = op.ref || {}, exif = false;
        if (op.kind === 'clean') {
          list = list.filter(function (s) { return /^(core|jfif|adobe|exif)$/.test(s.kind) || (op.keepIcc && s.kind === 'icc'); });
          tl = EMPTY; if (t) { exifApply(t, op); exif = true; } else list = list.filter(function (s) { return s.kind !== 'exif'; });
        } else if (touchesExif(op)) { t = t || emptyTiff(); exifApply(t, op); exif = true; }
        else if (r.src === 'seg') list = list.filter(function (s) { return s !== r.seg; });
        else if (r.src === 'xmp') list = list.map(function (s) { return s !== r.seg ? s : { m: 0xE1, kind: 'xmp', d: cat(latBytes(XMP_NS), xmpOut(op)) }; });
        else if (r.src === 'kinds') list = list.filter(function (s) { return r.kinds.indexOf(s.kind) < 0; });
        else if (r.src === 'tail') tl = EMPTY;
        else if (r.src === 'com') list = list.map(function (s) { return s !== r.seg ? s : op.kind === 'set' && op.value ? { m: 0xFE, kind: 'com', d: ENC.encode(op.value) } : null; }).filter(Boolean);
        else if (op.key === 'com') { var at = list.findIndex(function (s) { return s.kind === 'core'; }); list.splice(at < 0 ? list.length : at, 0, { m: 0xFE, kind: 'com', d: ENC.encode(op.value) }); }
        if (exif) {
          var tb = writeTiff(t);
          if (tb && tb.length + 8 > 65535) { t.thumb = null; tb = writeTiff(t); } // too big for one segment: the thumbnail goes
          if (tb && tb.length + 8 > 65535) throw new Error('The EXIF data is too large for a JPEG segment');
          var seg = tb && { m: 0xE1, kind: 'exif', d: cat(latBytes('Exif\0\0'), tb) }, i = list.findIndex(function (s) { return s.kind === 'exif'; });
          if (i >= 0) { if (seg) list[i] = seg; else list.splice(i, 1); }
          else if (seg) { var j = list.findIndex(function (s) { return s.kind !== 'jfif'; }); list.splice(j < 0 ? list.length : j, 0, seg); }
        }
        return cat.apply(null, [[0xFF, 0xD8]].concat(list.map(function (s) {
          if (s.d.length + 2 > 65535) throw new Error('Too large for a JPEG segment (64 KB at most)');
          return s.bare ? new Uint8Array([0xFF, s.m]) : cat([0xFF, s.m], w16(s.d.length + 2), s.d);
        }), [rest, tl]));
      }
    };
  }

  /* ---- PNG ---- */
  var PNG_SIG = latBytes('\x89PNG\r\n\x1a\n');
  var PNG_TEXT = ['Title', 'Author', 'Description', 'Copyright', 'Creation Time', 'Software', 'Source', 'Comment', 'Disclaimer', 'Warning'];
  function pngChunk(type, d) { var td = cat(latBytes(type), d); return cat(w32(d.length), td, w32(crc32(td))); }
  function pngTextChunk(key, value) {
    if (/^[\x20-\xff]*$/.test(value)) return { type: 'tEXt', d: cat(latBytes(key), [0], latBytes(value)) };
    return { type: 'iTXt', d: cat(latBytes(key), [0, 0, 0, 0, 0], ENC.encode(value)) }; // not compressed, no language
  }
  function pngText(c) {
    var d = c.d, z = d.indexOf(0), key = lat(d, 0, z);
    if (c.type === 'tEXt') return Promise.resolve({ key: key, value: lat(d, z + 1) });
    if (c.type === 'zTXt') return inflate(d.subarray(z + 2)).then(function (x) { return { key: key, value: lat(x) }; });
    var p = d.indexOf(0, d.indexOf(0, z + 3) + 1) + 1, body = d.subarray(p); // iTXt: flag, method, language, translated keyword
    return (d[z + 1] ? inflate(body) : Promise.resolve(body)).then(function (x) { return { key: key, value: text(x) }; });
  }
  function parsePng(b) {
    var chunks = [], p = 8;
    while (p + 12 <= b.length) {
      var n = rd32(b, p), type = lat(b, p + 4, p + 8);
      chunks.push({ type: type, d: b.subarray(p + 8, p + 8 + n) }); p += 12 + n;
      if (type === 'IEND') break;
    }
    var tail = b.subarray(p), texts = chunks.filter(function (c) { return /^(tEXt|zTXt|iTXt)$/.test(c.type); });
    return Promise.all(texts.map(function (c) { return pngText(c).catch(function () { return { key: c.type, value: 'Could not be decompressed' }; }); })).then(function (tv) {
      var groups = [], rows = [], tiff = null, exifC = chunks.filter(function (c) { return c.type === 'eXIf'; })[0];
      tv.forEach(function (v, i) {
        if (v.key === 'XML:com.adobe.xmp') groups.push(grp('XMP', xmpRows(v.value, { c: texts[i] }), { src: 'chunk', c: texts[i] }));
        else rows.push(rw(v.key, v.value, { src: 'chunk', c: texts[i], key: v.key }, true));
      });
      if (rows.length) groups.unshift(grp('Text', rows));
      if (exifC) { try { tiff = readTiff(exifC.d); groups = exifGroups(tiff).concat(groups); } catch (e) { groups.push(grp('EXIF', [rw('EXIF block', 'Damaged', { src: 'chunk', c: exifC })])); } }
      chunks.forEach(function (c) {
        if (c.type === 'tIME') groups.push(grp('Last modified', [rw('Time (UTC)', rd16(c.d, 0) + '-' + ('0' + c.d[2]).slice(-2) + '-' + ('0' + c.d[3]).slice(-2) + ' ' +
          [c.d[4], c.d[5], c.d[6]].map(function (x) { return ('0' + x).slice(-2); }).join(':'), { src: 'chunk', c: c })]));
        if (c.type === 'iCCP') groups.push(grp('Color profile', [rw('Color profile', cstr(c.d) + ', ' + CK.fmtSize(c.d.length) + ' compressed')], { src: 'chunk', c: c }, 'Keeps colors accurate'));
        if (c.type === 'caBX') groups.push(grp('Content credentials (C2PA)', [rw('Credentials', CK.fmtSize(c.d.length))], { src: 'chunk', c: c }));
      });
      if (tail.length) groups.push(grp('Data after the image', [rw('Hidden data', trailing(tail), { src: 'tail' })]));
      return {
        label: 'PNG image', groups: groups, notes: [],
        adds: PNG_TEXT.map(function (k) { return { key: 'png:' + k, label: k + ' (text)' }; }).concat(EXIF_ADD),
        apply: function (op) {
          var list = chunks.slice(), t = tiff ? cloneTiff(tiff) : null, tl = tail, r = op.ref || {}, exif = false;
          var beforeData = function (c) { var i = list.findIndex(function (x) { return x.type === 'IDAT'; }); list.splice(i < 0 ? list.length - 1 : i, 0, c); };
          if (op.kind === 'clean') {
            list = list.filter(function (c) { return !/^(tEXt|zTXt|iTXt|tIME|caBX)$/.test(c.type) && (op.keepIcc || c.type !== 'iCCP'); });
            tl = EMPTY; if (t) { exifApply(t, op); exif = true; }
          } else if (touchesExif(op)) { t = t || emptyTiff(); exifApply(t, op); exif = true; }
          else if (r.src === 'xmp') list = list.map(function (c) { return c !== r.c ? c : { type: 'iTXt', d: cat(latBytes('XML:com.adobe.xmp'), [0, 0, 0, 0, 0], xmpOut(op)) }; });
          else if (r.src === 'chunk') list = list.map(function (c) { return c !== r.c ? c : op.kind === 'set' && op.value ? pngTextChunk(r.key, op.value) : null; }).filter(Boolean);
          else if (r.src === 'tail') tl = EMPTY;
          else if (op.kind === 'add') beforeData(pngTextChunk(op.key.slice(4), op.value));
          if (exif) {
            var tb = writeTiff(t), i = list.findIndex(function (c) { return c.type === 'eXIf'; }), nc = tb && { type: 'eXIf', d: tb };
            if (i >= 0) { if (nc) list[i] = nc; else list.splice(i, 1); } else if (nc) beforeData(nc);
          }
          return cat.apply(null, [PNG_SIG].concat(list.map(function (c) { return pngChunk(c.type, c.d); }), [tl]));
        }
      };
    });
  }

  /* ---- WebP (RIFF chunks; the VP8X chunk flags which metadata is present) ---- */
  function parseWebp(b) {
    var chunks = [], p = 12;
    while (p + 8 <= b.length) { var n = rd32(b, p + 4, true); chunks.push({ type: lat(b, p, p + 4), d: b.subarray(p + 8, p + 8 + n) }); p += 8 + n + (n & 1); }
    var get = function (t) { return chunks.filter(function (c) { return c.type === t; })[0]; };
    var vp8x = get('VP8X'), exifC = get('EXIF'), groups = [], tiff = null;
    var exifData = function (c) { return lat(c.d, 0, 6) === 'Exif\0\0' ? c.d.subarray(6) : c.d; };
    if (exifC) { try { tiff = readTiff(exifData(exifC)); groups = exifGroups(tiff); } catch (e) { groups.push(grp('EXIF', [rw('EXIF block', 'Damaged', { src: 'chunk', c: exifC })])); } }
    if (get('XMP ')) groups.push(grp('XMP', xmpRows(text(get('XMP ').d), { c: get('XMP ') }), { src: 'chunk', c: get('XMP ') }));
    if (get('ICCP')) groups.push(grp('Color profile', [rw('Color profile', iccInfo(get('ICCP').d))], { src: 'chunk', c: get('ICCP') }, 'Keeps colors accurate'));
    return {
      label: 'WebP image', groups: groups, notes: vp8x ? [] : ['This is a simple WebP file: it has no room for metadata, so there is nothing to add.'], adds: vp8x ? EXIF_ADD : [],
      apply: function (op) {
        var list = chunks.slice(), t = tiff ? cloneTiff(tiff) : null, r = op.ref || {}, exif = false;
        if (op.kind === 'clean') { list = list.filter(function (c) { return c.type !== 'XMP ' && (op.keepIcc || c.type !== 'ICCP'); }); if (t) { exifApply(t, op); exif = true; } }
        else if (touchesExif(op)) { t = t || emptyTiff(); exifApply(t, op); exif = true; }
        else if (r.src === 'chunk') list = list.filter(function (c) { return c !== r.c; });
        else if (r.src === 'xmp') list = list.map(function (c) { return c !== r.c ? c : { type: 'XMP ', d: xmpOut(op) }; });
        if (exif) {
          var tb = writeTiff(t), i = list.findIndex(function (c) { return c.type === 'EXIF'; }), nc = tb && { type: 'EXIF', d: tb };
          if (i >= 0) { if (nc) list[i] = nc; else list.splice(i, 1); }
          else if (nc) { var x = list.findIndex(function (c) { return c.type === 'XMP '; }); list.splice(x < 0 ? list.length : x, 0, nc); }
        }
        var has = function (ty) { return list.some(function (c) { return c.type === ty; }); };
        list = list.map(function (c) {
          if (c.type !== 'VP8X') return c;
          var d = new Uint8Array(c.d); d[0] = (d[0] & ~0x2C) | (has('ICCP') ? 0x20 : 0) | (has('EXIF') ? 0x08 : 0) | (has('XMP ') ? 0x04 : 0);
          return { type: 'VP8X', d: d };
        });
        var body = cat.apply(null, list.map(function (c) { return cat(latBytes(c.type), w32(c.d.length, true), c.d, c.d.length & 1 ? [0] : []); }));
        return cat(latBytes('RIFF'), w32(body.length + 4, true), latBytes('WEBP'), body);
      }
    };
  }

  /* ---- GIF (comment and application extensions between the frames) ---- */
  function gifSkip(b, p) { while (p < b.length && b[p]) p += b[p] + 1; return p + 1; }
  function gifData(raw, from) { var out = [], p = from; while (p < raw.length && raw[p]) { out.push(raw.subarray(p + 1, p + 1 + raw[p])); p += raw[p] + 1; } return cat.apply(null, out); }
  function gifComment(s) {
    var d = ENC.encode(s), parts = [[0x21, 0xFE]];
    for (var i = 0; i < d.length; i += 255) { var c = d.subarray(i, i + 255); parts.push([c.length], c); }
    parts.push([0]);
    return { ext: 0xFE, raw: cat.apply(null, parts) };
  }
  function parseGif(b) {
    var f = b[10], p = 13 + (f & 0x80 ? 3 << ((f & 7) + 1) : 0), head = b.subarray(0, p), blocks = [];
    while (p < b.length) {
      var s = p, t = b[p];
      if (t === 0x3B) { p++; break; }
      if (t === 0x21) { p = gifSkip(b, p + 2); blocks.push({ ext: b[s + 1], raw: b.subarray(s, p) }); }
      else if (t === 0x2C) { var lf = b[p + 9]; p = gifSkip(b, p + 11 + (lf & 0x80 ? 3 << ((lf & 7) + 1) : 0)); blocks.push({ raw: b.subarray(s, p) }); }
      else throw new Error('This GIF is damaged (unknown block at byte ' + p + ')');
    }
    var tail = b.subarray(p), groups = [], coms = [];
    blocks.forEach(function (k) {
      if (k.ext === 0xFE) coms.push(rw('Comment', text(gifData(k.raw, 2)), { src: 'block', k: k }, true));
      if (k.ext === 0xFF) {
        var app = lat(k.raw, 3, 14);
        if (app === 'XMP DataXMP') { var x = lat(k.raw), a = x.indexOf('<?xpacket begin'), z = x.indexOf('<?xpacket end'); groups.push(grp('XMP', xmpRows(text(latBytes(x.slice(a < 0 ? 0 : a, z < 0 ? x.length : z)))), { src: 'block', k: k })); }
        if (app === 'ICCRGBG1012') groups.push(grp('Color profile', [rw('Color profile', iccInfo(gifData(k.raw, 14)))], { src: 'block', k: k, icc: true }, 'Keeps colors accurate'));
      }
    });
    if (coms.length) groups.unshift(grp('Comment', coms));
    if (tail.length) groups.push(grp('Data after the image', [rw('Hidden data', trailing(tail), { src: 'tail' })]));
    return {
      label: 'GIF image', groups: groups, notes: [], adds: [{ key: 'com', label: 'Comment' }],
      apply: function (op) {
        var list = blocks.slice(), tl = tail, r = op.ref || {};
        var isMeta = function (k) { return k.ext === 0xFE || (k.ext === 0xFF && lat(k.raw, 3, 14) === 'XMP DataXMP') || (k.ext === 0xFF && !op.keepIcc && lat(k.raw, 3, 14) === 'ICCRGBG1012'); };
        if (op.kind === 'clean') { list = list.filter(function (k) { return !isMeta(k); }); tl = EMPTY; }
        else if (r.src === 'block') list = list.map(function (k) { return k !== r.k ? k : op.kind === 'set' && op.value ? gifComment(op.value) : null; }).filter(Boolean);
        else if (r.src === 'tail') tl = EMPTY;
        else if (op.kind === 'add') { var i = list.findIndex(function (k) { return k.ext == null; }); list.splice(i < 0 ? list.length : i, 0, gifComment(op.value)); }
        return cat.apply(null, [head].concat(list.map(function (k) { return k.raw; }), [[0x3B], tl]));
      }
    };
  }

  /* ---- PDF: the document information dictionary, changed by an incremental update; old values are blanked in place ---- */
  var PDF_LABELS = { Title: 'Title', Author: 'Author', Subject: 'Subject', Keywords: 'Keywords', Creator: 'Created with', Producer: 'PDF producer',
    CreationDate: 'Created', ModDate: 'Modified', Trapped: 'Trapped' };
  var PDF_ADD = ['Title', 'Author', 'Subject', 'Keywords', 'Creator', 'Producer'];
  var PESC = { n: 10, r: 13, t: 9, b: 8, f: 12, '(': 40, ')': 41, '\\': 92 };
  function skipWs(s, i) {
    for (;;) {
      while (i < s.length && /[\s\0]/.test(s[i])) i++;
      if (s[i] !== '%') return i;
      while (i < s.length && s[i] !== '\n' && s[i] !== '\r') i++;
    }
  }
  // One value at s[i]: { a, z } (its span) plus str (bytes of a string) or name
  function pdfValue(s, i) {
    var c = s[i], j, depth = 0;
    if (c === '(') {
      var bytes = [];
      for (j = i; j < s.length; j++) {
        var ch = s[j];
        if (ch === '\\') {
          var n = s[++j], o = /^[0-7]{1,3}/.exec(s.substr(j, 3));
          if (n in PESC) bytes.push(PESC[n]);
          else if (o) { bytes.push(parseInt(o[0], 8) & 255); j += o[0].length - 1; }
          else if (n === '\r') { if (s[j + 1] === '\n') j++; }
          else if (n !== '\n') bytes.push(n.charCodeAt(0) & 255);
          continue;
        }
        if (ch === '(') { if (depth++) bytes.push(40); continue; }
        if (ch === ')') { if (--depth === 0) break; bytes.push(41); continue; }
        bytes.push(ch.charCodeAt(0) & 255);
      }
      return { a: i, z: j + 1, str: new Uint8Array(bytes) };
    }
    if (c === '<' && s[i + 1] !== '<') {
      j = s.indexOf('>', i);
      var h = s.slice(i + 1, j).replace(/[^0-9a-f]/gi, '');
      return { a: i, z: j + 1, str: CK.hexToBytes(h.length & 1 ? h + '0' : h), hex: true };
    }
    if (c === '<' || c === '[') { // a nested dictionary or array, kept as written
      var open = c === '<' ? '<<' : '[', close = c === '<' ? '>>' : ']';
      for (j = i; j < s.length;) {
        if (s[j] === '(') { j = pdfValue(s, j).z; continue; }
        if (s.substr(j, open.length) === open) { depth++; j += open.length; continue; }
        if (s.substr(j, close.length) === close) { j += close.length; if (!--depth) break; continue; }
        if (s[j] === '<' && s[j + 1] !== '<') { j = s.indexOf('>', j) + 1; continue; }
        j++;
      }
      return { a: i, z: j };
    }
    if (c === '/') { j = i + 1; while (j < s.length && !/[\s\0\/<>\[\]()%{}]/.test(s[j])) j++; return { a: i, z: j, name: s.slice(i + 1, j) }; }
    var m = /^(?:[+-]?(?:\d+\.?\d*|\.\d+)(?:\s+\d+\s+R\b)?|true|false|null)/.exec(s.substr(i, 40));
    return { a: i, z: i + (m ? m[0].length : 1) };
  }
  function pdfDict(s, i) {
    var list = [];
    i = s.indexOf('<<', i) + 2;
    for (;;) {
      i = skipWs(s, i);
      if (i >= s.length || s[i] !== '/') break;
      var k = pdfValue(s, i), v = pdfValue(s, skipWs(s, k.z));
      list.push({ key: k.name, v: v, raw: s.slice(v.a, v.z) }); i = v.z;
    }
    return { list: list, end: s.substr(i, 2) === '>>' ? i + 2 : i };
  }
  function dget(d, k) { for (var i = 0; i < d.list.length; i++) if (d.list[i].key === k) return d.list[i]; return null; }
  function pdfStr(b) {
    if (b[0] === 0xFE && b[1] === 0xFF) return utf16(b.subarray(2), false);
    if (b[0] === 0xFF && b[1] === 0xFE) return utf16(b.subarray(2), true);
    if (b[0] === 0xEF && b[1] === 0xBB && b[2] === 0xBF) return text(b.subarray(3));
    return lat(b);
  }
  function pdfDate(v) {
    var m = /^D:(\d{4})(\d\d)?(\d\d)?(\d\d)?(\d\d)?(\d\d)?([Z+-])?(\d\d)?'?(\d\d)?/.exec(v);
    if (!m) return v;
    return m[1] + '-' + (m[2] || '01') + '-' + (m[3] || '01') + (m[4] ? ' ' + m[4] + ':' + (m[5] || '00') + ':' + (m[6] || '00') : '') +
      (m[7] === 'Z' ? ' UTC' : m[7] ? ' ' + m[7] + (m[8] || '00') + ':' + (m[9] || '00') : '');
  }
  function pdfLit(v) {
    if (/^[\x20-\x7e]*$/.test(v)) return '(' + v.replace(/[\\()]/g, '\\$&') + ')';
    var h = 'FEFF'; for (var i = 0; i < v.length; i++) h += hex4(v.charCodeAt(i)); // UTF-16BE text string
    return '<' + h + '>';
  }
  function pdfObjects(s) { // every "num gen obj" header, oldest first
    var re = /(?:^|[^\d])(\d+)\s+(\d+)\s+obj\b/g, out = [], m;
    while ((m = re.exec(s))) out.push({ num: +m[1], gen: +m[2], at: m.index, body: re.lastIndex });
    return out;
  }
  function pdfOwner(objs, pos) { var o = null; for (var i = 0; i < objs.length && objs[i].body <= pos; i++) o = objs[i]; return o; }
  function pdfStream(s, d) { // the byte span of an object's stream data
    var i = skipWs(s, d.end); if (s.substr(i, 6) !== 'stream') return null;
    i += 6; if (s[i] === '\r') i++; if (s[i] === '\n') i++;
    var len = dget(d, 'Length'), n = len && /^\d+$/.test(len.raw) ? +len.raw : -1, z;
    if (n >= 0 && s.substr(skipWs(s, i + n), 9) === 'endstream') z = i + n;
    else { z = s.indexOf('endstream', i); if (z < 0) return null; if (s[z - 1] === '\n') z--; if (s[z - 1] === '\r') z--; }
    return { a: i, z: z };
  }
  function pdfFilter(d) { var f = dget(d, 'Filter'); return !f ? '' : /^\[?\s*\/FlateDecode\s*\]?$/.test(f.raw) ? 'flate' : 'other'; }
  function pdfData(b, d, r) { var f = pdfFilter(d), x = b.subarray(r.a, r.z); return f === '' ? Promise.resolve(x) : f === 'flate' ? inflate(x) : Promise.reject(new Error('unsupported filter')); }
  // A zlib stream of exactly n bytes that inflates to spaces: replaces compressed XMP without moving any offsets
  function zlibSpaces(n) {
    var parts = [[0x78, 0x01]], left = n - 6, total = 0;
    while (left > 0) {
      var k = Math.min(65535, left - 5);
      if (left - 5 - k > 0 && left - 5 - k < 5) k -= 5;
      if (k < 0) return null;
      var last = left - 5 - k === 0;
      parts.push([last ? 1 : 0, k & 255, k >> 8, ~k & 255, (~k >> 8) & 255], new Uint8Array(k).fill(32));
      total += k; left -= 5 + k;
    }
    var a = 1, c = 0; for (var i = 0; i < total; i++) { a = (a + 32) % 65521; c = (c + a) % 65521; }
    parts.push(w32((c << 16 | a) >>> 0));
    return left === 0 ? cat.apply(null, parts) : null;
  }
  function parsePdf(b) {
    var s = lat(b), objs = pdfObjects(s), notes = [];
    var sx = (s.match(/startxref\s+\d+/g) || []).pop(), prev = sx ? +/\d+$/.exec(sx)[0] : -1, tr;
    if (prev >= 0 && s.substr(prev, 4) === 'xref') tr = { classic: true, d: pdfDict(s, s.indexOf('trailer', prev)) };
    else { var xo = objs.filter(function (o) { return o.at >= prev - 1 && o.at <= prev + 1; })[0]; if (xo) tr = { classic: false, d: pdfDict(s, xo.body) }; }
    if (!tr || !dget(tr.d, 'Root')) throw new Error('This PDF is damaged (its cross-reference table was not found)');
    var enc = !!dget(tr.d, 'Encrypt'), ir = dget(tr.d, 'Info') || ((s.match(/\/Info\s+\d+\s+\d+\s+R/g) || []).pop() ? { raw: (s.match(/\/Info\s+\d+\s+\d+\s+R/g) || []).pop().slice(5) } : null);
    var im = ir && /(\d+)\s+(\d+)\s+R/.exec(ir.raw), num = im ? +im[1] : -1, gen = im ? +im[2] : 0;
    var copies = objs.filter(function (o) { return o.num === num && o.gen === gen && s.substr(skipWs(s, o.body), 2) === '<<'; }).map(function (o) { return pdfDict(s, o.body); });
    var metas = [], re = /\/Type\s*\/Metadata\b/g, m;
    while ((m = re.exec(s))) { var mo = pdfOwner(objs, m.index); if (mo && !metas.some(function (x) { return x.o === mo; })) { var md = pdfDict(s, mo.body), r = pdfStream(s, md); if (r) metas.push({ o: mo, d: md, r: r }); } }
    // The information can sit inside a compressed object stream (PDF 1.5 and later)
    function packed() {
      if (num < 0 || copies.length) return Promise.resolve(null);
      var streams = [], re2 = /\/Type\s*\/ObjStm\b/g, m2;
      while ((m2 = re2.exec(s))) { var o = pdfOwner(objs, m2.index); if (o) streams.push(o); }
      return streams.reduce(function (pr, o) {
        return pr.then(function (found) {
          if (found) return found;
          var d = pdfDict(s, o.body), r = pdfStream(s, d);
          return r ? pdfData(b, d, r).then(function (x) {
            var first = +(dget(d, 'First') || { raw: 0 }).raw, nums = lat(x, 0, first).trim().split(/\s+/).map(Number);
            for (var k = 0; k < nums.length; k += 2) if (nums[k] === num) { var t = lat(x, first + nums[k + 1]); return pdfDict(t, 0); }
            return null;
          }, function () { return null; }) : null;
        });
      }, Promise.resolve(null));
    }
    return packed().then(function (pk) {
      var info = copies.length ? copies[copies.length - 1] : pk;
      if (pk) notes.push('The document information is inside a compressed object stream: changes are added as an update, and the old values stay readable inside that stream.');
      return Promise.all(metas.map(function (x) { return pdfData(b, x.d, x.r).then(text, function () { return null; }); })).then(function (xmps) {
        var groups = [], entries = info ? info.list.slice() : [];
        if (enc) notes.unshift('This PDF is encrypted: its metadata cannot be read or changed here.');
        else {
          var rows = entries.map(function (e) {
            var v = e.v.str ? pdfStr(e.v.str) : e.v.name != null ? e.v.name : e.raw;
            if (/Date$/.test(e.key)) v = pdfDate(v);
            return rw(PDF_LABELS[e.key] || e.key, v, { src: 'info', key: e.key }, !!e.v.str && !/Date$/.test(e.key));
          });
          if (rows.length) groups.push(grp('Document information', rows, { src: 'info', all: true }));
          var xr = [];
          xmps.forEach(function (x) { xr = xr.concat(x == null ? [rw('XMP', 'Stored in a way not read here')] : xmpRows(x)); });
          if (metas.length) groups.push(grp('XMP', xr, { src: 'xmp' }, 'Many PDF readers show these values first'));
        }
        return {
          label: 'PDF document', groups: groups, notes: notes, adds: enc ? [] : PDF_ADD.map(function (k) { return { key: 'pdf:' + k, label: PDF_LABELS[k] }; }),
          apply: function (op) {
            if (enc) throw new Error('This PDF is encrypted: its metadata cannot be changed here');
            var out = new Uint8Array(b), r = op.ref || {}, list = entries.map(function (e) { return { key: e.key, raw: e.raw }; }), blankXmp = false, kept = true;
            if (op.kind === 'clean' || (op.kind === 'group' && r.src === 'info')) list = [];
            if (op.kind === 'clean' || r.src === 'xmp') blankXmp = true;
            var key = op.kind === 'add' ? op.key.slice(4) : r.key;
            if (key && op.kind !== 'group') {
              list = list.filter(function (e) { return e.key !== key; });
              if ((op.kind === 'set' || op.kind === 'add') && op.value) list.push({ key: key, raw: pdfLit(op.value) });
            }
            // Earlier copies of the information are blanked, so old values do not stay readable in the file
            copies.forEach(function (d) { d.list.forEach(function (e) {
              if (!e.v.str) return;
              for (var i = e.v.a + 1; i < e.v.z - 1; i++) out[i] = e.v.hex ? ((i - e.v.a) & 1 ? 0x32 : 0x30) : 0x20;
            }); });
            if (blankXmp) metas.forEach(function (x) {
              var f = pdfFilter(x.d), n = x.r.z - x.r.a, z = f === 'flate' ? zlibSpaces(n) : f === '' ? new Uint8Array(n).fill(32) : null;
              if (z) out.set(z, x.r.a); else kept = false;
            });
            if (!kept) notes.push('An XMP block uses a compression this tool cannot rewrite, so it was left as it was.');
            var size = Math.max(+(dget(tr.d, 'Size') || { raw: 0 }).raw || 0, num + 1), n = num < 0 ? size : num, g = num < 0 ? 0 : gen;
            if (num < 0) size++;
            var root = dget(tr.d, 'Root').raw, id = dget(tr.d, 'ID'), off = out.length + 1;
            var obj = n + ' ' + g + ' obj\n<<' + list.map(function (e) { return ' /' + e.key + ' ' + e.raw; }).join('') + ' >>\nendobj\n', xpos = off + obj.length;
            var common = ' /Root ' + root + ' /Info ' + n + ' ' + g + ' R /Prev ' + prev + (id ? ' /ID ' + id.raw : '');
            var pad = function (v, w) { return ('0000000000' + v).slice(-w); }, tail;
            if (tr.classic) {
              tail = 'xref\n' + n + ' 1\n' + pad(off, 10) + ' ' + pad(g, 5) + ' n\r\ntrailer\n<< /Size ' + size + common + ' >>\nstartxref\n' + xpos + '\n%%EOF\n';
            } else { // the file uses cross-reference streams, so the update adds one too
              var xn = size, row = function (o, gg) { return String.fromCharCode.apply(null, [1].concat(w32(o), w16(gg))); }, rows = row(off, g) + row(xpos, 0);
              tail = xn + ' 0 obj\n<< /Type /XRef /Size ' + (xn + 1) + ' /Index [' + n + ' 1 ' + xn + ' 1] /W [1 4 2]' + common + ' /Length ' + rows.length +
                ' >>\nstream\n' + rows + '\nendstream\nendobj\nstartxref\n' + xpos + '\n%%EOF\n';
            }
            return cat(out, latBytes('\n' + obj + tail));
          }
        };
      });
    });
  }

  /* ---- ZIP (Office and OpenDocument files): read the directory, rewrite changed entries uncompressed ---- */
  function readZip(b) {
    var e = -1;
    for (var i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b[i] === 0x50 && b[i + 1] === 0x4B && b[i + 2] === 5 && b[i + 3] === 6) { e = i; break; }
    if (e < 0) throw new Error('This ZIP file is damaged (no central directory)');
    var n = rd16(b, e + 10, true), p = rd32(b, e + 16, true), list = [];
    if (p === 0xFFFFFFFF || n === 0xFFFF) throw new Error('ZIP64 archives are not supported');
    for (var k = 0; k < n; k++) {
      if (rd32(b, p, true) !== 0x02014B50) throw new Error('This ZIP file is damaged (bad central directory)');
      var nl = rd16(b, p + 28, true), xl = rd16(b, p + 30, true), cl = rd16(b, p + 32, true), lho = rd32(b, p + 42, true);
      var ds = lho + 30 + rd16(b, lho + 26, true) + rd16(b, lho + 28, true);
      list.push({ name: text(b.subarray(p + 46, p + 46 + nl)), cd: b.subarray(p, p + 46 + nl + xl + cl), method: rd16(b, p + 10, true), flags: rd16(b, p + 8, true),
        data: b.subarray(ds, ds + rd32(b, p + 20, true)) });
      p += 46 + nl + xl + cl;
    }
    return { entries: list, comment: b.subarray(e + 22, e + 22 + rd16(b, e + 20, true)) };
  }
  function zipEntry(en) {
    if (en.flags & 1) return Promise.reject(new Error('Encrypted files are not supported'));
    return en.method === 0 ? Promise.resolve(en.data) : en.method === 8 ? inflate(en.data, 'deflate-raw') : Promise.reject(new Error('Unsupported ZIP compression'));
  }
  function writeZip(z, changed) { // changed: name -> new bytes (stored uncompressed)
    var parts = [], cds = [], off = 0;
    z.entries.forEach(function (en) {
      var cd = new Uint8Array(en.cd), nb = changed[en.name], data = nb || en.data, nl = rd16(cd, 28, true);
      cd[8] &= ~8; // sizes and CRC sit in the headers, not in a data descriptor after the data
      if (nb) { cd.set([0, 0], 10); cd.set(w32(crc32(nb), true), 16); cd.set(w32(nb.length, true), 20); cd.set(w32(nb.length, true), 24); }
      cd.set(w32(off, true), 42);
      var local = cat(w32(0x04034B50, true), cd.subarray(6, 28), [0, 0, 0, 0], cd.subarray(46, 46 + nl)); // local header from the central one, no extra field
      local.set(w16(nl, true), 26);
      parts.push(local, data); cds.push(cd); off += local.length + data.length;
    });
    var dir = cat.apply(null, cds), n = z.entries.length;
    return cat.apply(null, parts.concat([dir, cat(w32(0x06054B50, true), [0, 0, 0, 0], w16(n, true), w16(n, true), w32(dir.length, true), w32(off, true), w16(z.comment.length, true), z.comment)]));
  }

  /* ---- Office / OpenDocument properties (XML parts inside the ZIP) ---- */
  var PARTS = [
    { path: 'docProps/core.xml', title: 'Document properties', root: 'cp:coreProperties', edit: 'all', clean: 'all',
      labels: { 'dc:title': 'Title', 'dc:subject': 'Subject', 'dc:creator': 'Author', 'cp:keywords': 'Keywords', 'dc:description': 'Comments', 'cp:lastModifiedBy': 'Last saved by',
        'cp:revision': 'Revision number', 'dcterms:created': 'Created', 'dcterms:modified': 'Modified', 'cp:lastPrinted': 'Last printed', 'cp:category': 'Category',
        'cp:contentStatus': 'Status', 'dc:language': 'Language', 'cp:version': 'Version', 'dc:identifier': 'Identifier' },
      add: ['dc:title', 'dc:subject', 'dc:creator', 'cp:keywords', 'dc:description', 'cp:category', 'cp:lastModifiedBy'] },
    { path: 'docProps/app.xml', title: 'Application properties', root: 'Properties', edit: ['Company', 'Manager', 'HyperlinkBase'],
      clean: ['Company', 'Manager', 'Template', 'HyperlinkBase', 'TotalTime', 'Application', 'AppVersion'],
      labels: { Application: 'Application', AppVersion: 'Application version', Company: 'Company', Manager: 'Manager', Template: 'Template', TotalTime: 'Total editing time (minutes)',
        Pages: 'Pages', Words: 'Words', Characters: 'Characters', CharactersWithSpaces: 'Characters with spaces', Lines: 'Lines', Paragraphs: 'Paragraphs', Slides: 'Slides',
        Notes: 'Notes', HiddenSlides: 'Hidden slides', MMClips: 'Media clips', PresentationFormat: 'Presentation format', DocSecurity: 'Security', HyperlinkBase: 'Hyperlink base',
        ScaleCrop: 'Scale crop', LinksUpToDate: 'Links up to date', SharedDoc: 'Shared document', HyperlinksChanged: 'Hyperlinks changed' },
      add: ['Company', 'Manager'] },
    { path: 'docProps/custom.xml', title: 'Custom properties', root: 'Properties', custom: true },
    { path: 'meta.xml', title: 'Document properties', root: 'office:meta', edit: ['dc:title', 'dc:subject', 'dc:description', 'meta:keyword', 'dc:creator', 'meta:initial-creator'], clean: 'all',
      labels: { 'dc:title': 'Title', 'dc:subject': 'Subject', 'dc:description': 'Description', 'meta:keyword': 'Keyword', 'meta:initial-creator': 'Created by', 'dc:creator': 'Last saved by',
        'meta:creation-date': 'Created', 'dc:date': 'Modified', 'meta:generator': 'Created with', 'meta:editing-cycles': 'Revision number', 'meta:editing-duration': 'Total editing time',
        'meta:print-date': 'Last printed', 'meta:printed-by': 'Printed by', 'meta:document-statistic': 'Statistics', 'meta:template': 'Template', 'dc:language': 'Language' },
      add: ['dc:title', 'dc:subject', 'dc:description', 'dc:creator'] }
  ];
  function qre(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function leafRe(name) { return new RegExp('<(' + (name ? qre(name) : '[\\w:.-]+') + ')((?:\\s[^>]*?)?)(?:/>|>([^<]*)</\\1\\s*>)', 'g'); }
  function xmlLeaves(xml) {
    var re = leafRe(), out = [], seen = {}, m;
    while ((m = re.exec(xml))) {
      if (/^vt:/.test(m[1])) continue;
      var attrs = {}; m[2].replace(/([\w:.-]+)\s*=\s*"([^"]*)"/g, function (x, k, v) { attrs[k] = xmlUnesc(v); return x; });
      out.push({ name: m[1], idx: seen[m[1]] = (seen[m[1]] || 0) + (seen[m[1]] == null ? 0 : 1), value: m[3] != null ? xmlUnesc(m[3]) : null, attrs: attrs });
    }
    return out;
  }
  function setLeaf(xml, name, idx, value) { // value null removes the element
    var k = -1;
    return xml.replace(leafRe(name), function (m, n, attrs) { if (++k !== idx) return m; return value == null ? '' : '<' + n + attrs + '>' + xmlEsc(value) + '</' + n + '>'; });
  }
  function cleanPart(p, xml, all) {
    if (p.custom) return xml.replace(/<property\b[\s\S]*?<\/property>/g, '');
    var names = p.clean === 'all' || all ? null : p.clean;
    return xml.replace(leafRe(), function (m, n) { return /^vt:/.test(n) || n === p.root || (names && names.indexOf(n) < 0) ? m : ''; });
  }
  function parseOffice(b) {
    var z = readZip(b), byName = {};
    z.entries.forEach(function (e) { byName[e.name] = e; });
    var has = function (re) { return z.entries.some(function (e) { return re.test(e.name); }); };
    var mime = byName.mimetype ? lat(byName.mimetype.data) : '';
    var label = has(/^word\//) ? 'Word document' : has(/^xl\//) ? 'Excel workbook' : has(/^ppt\//) ? 'PowerPoint presentation' :
      /opendocument\.text/.test(mime) ? 'OpenDocument text' : /opendocument\.spreadsheet/.test(mime) ? 'OpenDocument spreadsheet' :
      /opendocument\.presentation/.test(mime) ? 'OpenDocument presentation' : /opendocument/.test(mime) ? 'OpenDocument file' : 'ZIP archive';
    var parts = PARTS.filter(function (p) { return byName[p.path]; });
    return Promise.all(parts.map(function (p) { return zipEntry(byName[p.path]).then(text); })).then(function (xmls) {
      var groups = [], notes = [], adds = [], X = {};
      parts.forEach(function (p, i) {
        var xml = X[p.path] = xmls[i], rows = [];
        if (p.custom) {
          xml.replace(/<property\b[^>]*\bname="([^"]*)"[^>]*>\s*<vt:[\w]+>([^<]*)<\/vt:[\w]+>\s*<\/property>/g, function (m, n, v) { rows.push(rw(xmlUnesc(n), xmlUnesc(v), { src: 'custom', part: p.path, name: n })); return m; });
        } else {
          xmlLeaves(xml).forEach(function (l) {
            if (l.name === p.root) return; // an emptied part
            var lab = l.name === 'meta:user-defined' ? l.attrs['meta:name'] || 'User defined' : p.labels[l.name] || l.name;
            var val = l.value != null ? l.value : Object.keys(l.attrs).map(function (k) { return k.replace(/^[\w-]+:/, '') + ' ' + l.attrs[k]; }).join(', ');
            var date = /^(dcterms:|meta:creation-date$|meta:print-date$|dc:date$|cp:lastPrinted$)/.test(l.name); // shown reformatted, so not edited as text
            rows.push(rw(lab, date ? val.replace('T', ' ').replace(/Z$/, ' UTC') : val,
              { src: 'leaf', part: p.path, name: l.name, idx: l.idx }, !date && l.value != null && (p.edit === 'all' || (p.edit || []).indexOf(l.name) >= 0)));
          });
          (p.add || []).forEach(function (n) { adds.push({ key: p.path + '|' + n, label: p.labels[n] }); });
        }
        if (rows.length) groups.push(grp(p.title, rows, { src: 'part', part: p.path }));
      });
      if (!parts.length) notes.push('This file has no document properties to read.');
      if (byName['word/comments.xml']) notes.push('This document has comments: the names of their authors are part of the document itself, not its properties.');
      return {
        label: label, groups: groups, notes: notes, adds: adds,
        apply: function (op) {
          var r = op.ref || {}, nx = {};
          var P = function (path) { return parts.filter(function (p) { return p.path === path; })[0]; };
          var cur = function (path) { return nx[path] != null ? nx[path] : X[path]; };
          if (op.kind === 'clean') parts.forEach(function (p) { nx[p.path] = cleanPart(p, X[p.path]); });
          else if (op.kind === 'group') nx[r.part] = cleanPart(P(r.part), X[r.part], true);
          else if (r.src === 'custom') nx[r.part] = X[r.part].replace(new RegExp('<property\\b[^>]*\\bname="' + qre(r.name) + '"[\\s\\S]*?</property>'), '');
          else if (r.src === 'leaf') nx[r.part] = setLeaf(X[r.part], r.name, r.idx, op.kind === 'set' && op.value ? op.value : null);
          else if (op.kind === 'add') {
            var k = op.key.split('|'), p = P(k[0]), xml = cur(k[0]);
            if (leafRe(k[1]).test(xml)) nx[k[0]] = setLeaf(xml, k[1], 0, op.value);
            else { var at = xml.lastIndexOf('</' + p.root + '>'); nx[k[0]] = xml.slice(0, at) + '<' + k[1] + '>' + xmlEsc(op.value) + '</' + k[1] + '>' + xml.slice(at); }
          }
          var changed = {};
          Object.keys(nx).forEach(function (path) { changed[path] = ENC.encode(nx[path]); });
          return writeZip(z, changed);
        }
      };
    });
  }

  /* ---- MP3: ID3 version 2 tag at the start, version 1 tag in the last 128 bytes ---- */
  var ID3_LABELS = { TIT2: 'Title', TPE1: 'Artist', TALB: 'Album', TPE2: 'Album artist', TYER: 'Year', TDRC: 'Recording date', TCON: 'Genre', TRCK: 'Track',
    TPOS: 'Disc', TCOM: 'Composer', TEXT: 'Lyricist', TCOP: 'Copyright', TENC: 'Encoded by', TSSE: 'Encoder settings', TBPM: 'Beats per minute', TKEY: 'Key',
    TLAN: 'Language', TPUB: 'Publisher', TSRC: 'ISRC code', TOWN: 'File owner', TDEN: 'Encoding time', TDTG: 'Tagging time', TIT1: 'Grouping', TIT3: 'Subtitle',
    TLEN: 'Length (ms)', TMED: 'Media type', TOPE: 'Original artist', TSOA: 'Album sort order', TSOP: 'Artist sort order', TSOT: 'Title sort order',
    COMM: 'Comment', USLT: 'Lyrics', APIC: 'Cover picture', PRIV: 'Private data', POPM: 'Rating', PCNT: 'Play count', GEOB: 'Embedded object', UFID: 'Unique file ID',
    WXXX: 'Link', WOAR: 'Artist web page', WCOM: 'Purchase page', WOAF: 'Audio file web page', MCDI: 'Music CD identifier' };
  var ID3_ADD = ['TIT2', 'TPE1', 'TALB', 'TPE2', 'TCON', 'TRCK', 'TCOM', 'COMM'];
  function ss(b, o) { return (b[o] & 127) << 21 | (b[o + 1] & 127) << 14 | (b[o + 2] & 127) << 7 | (b[o + 3] & 127); }
  function ssBytes(n) { return [n >> 21 & 127, n >> 14 & 127, n >> 7 & 127, n & 127]; }
  function id3Str(b, e) {
    var s = e === 0 ? lat(b) : e === 3 ? text(b) : e === 1 ? (b[0] === 0xFE && b[1] === 0xFF ? utf16(b.subarray(2), false) : utf16(b, true)) : utf16(b, false);
    return s.replace(/\0+$/, '').replace(/\0﻿?/g, '; ');
  }
  function id3End(d, from, e) { // end of a terminated string, and where the next part starts
    if (e === 1 || e === 2) { for (var i = from; i + 1 < d.length; i += 2) if (!d[i] && !d[i + 1]) return [i, i + 2]; return [d.length, d.length]; }
    var z = d.indexOf(0, from); return z < 0 ? [d.length, d.length] : [z, z + 1];
  }
  function id3Row(f, ver) {
    var id = f.id, d = f.d, e = d[0], lab = ID3_LABELS[id] || 'Frame ' + id, val, edit = false, q;
    if (id === 'TXXX') { q = id3End(d, 1, e); lab = 'Custom: ' + id3Str(d.subarray(1, q[0]), e); val = id3Str(d.subarray(q[1]), e); }
    else if (id === 'WXXX') { q = id3End(d, 1, e); lab = 'Link: ' + id3Str(d.subarray(1, q[0]), e); val = lat(d, q[1]); }
    else if (id[0] === 'T') { val = id3Str(d.subarray(1), e); edit = true; }
    else if (id[0] === 'W') val = lat(d);
    else if (id === 'COMM' || id === 'USLT') { q = id3End(d, 4, e); val = id3Str(d.subarray(q[1]), e); edit = id === 'COMM'; }
    else if (id === 'APIC') { var me = d.indexOf(0, 1); q = id3End(d, me + 2, e); val = lat(d, 1, me) + ', ' + CK.fmtSize(d.length - q[1]) + (d[me + 1] === 3 ? ' (front cover)' : ''); }
    else if (id === 'PRIV' || id === 'UFID') { var z = d.indexOf(0); val = lat(d, 0, z) + ' (' + CK.fmtSize(d.length - z - 1) + ')'; }
    else if (id === 'POPM') { var z2 = d.indexOf(0); val = lat(d, 0, z2) + ': ' + d[z2 + 1] + ' out of 255'; }
    else val = CK.fmtSize(d.length) + ' of data';
    return rw(lab, val, { src: 'frame', f: f }, edit);
  }
  function id3Frame(id, value, ver) {
    var t = ver === 4 ? cat([3], ENC.encode(value)) : cat([1, 0xFF, 0xFE], u16le(value)); // UTF-8 in version 2.4, UTF-16 in 2.3
    if (id === 'COMM') t = ver === 4 ? cat([3], latBytes('eng'), [0], ENC.encode(value)) : cat([1], latBytes('eng'), [0xFF, 0xFE, 0, 0, 0xFF, 0xFE], u16le(value));
    return { id: id, flags: new Uint8Array(2), d: t };
  }
  function parseMp3(b) {
    var v2 = null, frames = [], notes = [], groups = [];
    if (lat(b, 0, 3) === 'ID3') {
      var ver = b[3], fl = b[5], size = ss(b, 6), end = Math.min(b.length, 10 + size + (fl & 0x10 ? 10 : 0)), p = 10;
      v2 = { ver: ver, end: end, readable: ver >= 3 && !(fl & 0x80) };
      if (v2.readable) {
        if (fl & 0x40) p += ver === 4 ? ss(b, 10) : 4 + rd32(b, 10);
        while (p + 10 <= 10 + size) {
          var id = lat(b, p, p + 4); if (!/^[A-Z0-9]{4}$/.test(id)) break;
          var n = ver === 4 ? ss(b, p + 4) : rd32(b, p + 4); if (p + 10 + n > 10 + size) break;
          frames.push({ id: id, flags: b.subarray(p + 8, p + 10), d: b.subarray(p + 10, p + 10 + n) }); p += 10 + n;
        }
      } else notes.push('This ID3 tag uses an older or unsynchronised layout that is not read here; it can still be removed.');
      groups.push(grp('ID3 tag (version 2.' + ver + ')', frames.map(function (f) { return id3Row(f, ver); }), { src: 'v2' }));
    }
    var v1 = b.length >= 128 && lat(b, b.length - 128, b.length - 125) === 'TAG' ? b.subarray(b.length - 128) : null;
    if (v1) {
      var f1 = function (a, z) { return cstr(v1.subarray(a, z)); };
      groups.push(grp('ID3 version 1 tag', [rw('Title', f1(3, 33)), rw('Artist', f1(33, 63)), rw('Album', f1(63, 93)), rw('Year', f1(93, 97)), rw('Comment', f1(97, 127)),
        rw('Genre', v1[127] === 255 ? '' : 'Number ' + v1[127])].filter(function (r) { return r.value; }), { src: 'v1' }));
    }
    var audio = b.subarray(v2 ? v2.end : 0, v1 ? b.length - 128 : b.length), V = v2 && v2.readable ? v2.ver : 3;
    return {
      label: 'MP3 audio', groups: groups, notes: notes, adds: !v2 || v2.readable ? ID3_ADD.concat([V === 4 ? 'TDRC' : 'TYER']).map(function (k) { return { key: 'id3:' + k, label: ID3_LABELS[k] }; }) : [],
      apply: function (op) {
        var r = op.ref || {}, fr = frames.slice(), tag = v2 ? b.subarray(0, v2.end) : EMPTY, one = v1 || EMPTY, rebuild = false;
        if (op.kind === 'clean') { tag = EMPTY; one = EMPTY; }
        else if (r.src === 'v2') tag = EMPTY;
        else if (r.src === 'v1') one = EMPTY;
        else if (r.src === 'frame') { fr = fr.map(function (f) { return f !== r.f ? f : op.kind === 'set' && op.value ? id3Frame(f.id, op.value, V) : null; }).filter(Boolean); rebuild = true; }
        else if (op.kind === 'add') { var id = op.key.slice(4); fr = fr.filter(function (f) { return f.id !== id; }); fr.push(id3Frame(id, op.value, V)); rebuild = true; }
        if (rebuild) {
          var body = cat.apply(null, fr.map(function (f) { return cat(latBytes(f.id), V === 4 ? ssBytes(f.d.length) : w32(f.d.length), f.flags, f.d); }));
          tag = fr.length ? cat(latBytes('ID3'), [V, 0, 0], ssBytes(body.length), body) : EMPTY;
        }
        return cat(tag, audio, one);
      }
    };
  }

  /* ---- Which reader, from the leading bytes ---- */
  var SUPPORTED = 'JPEG, PNG, WebP and GIF images, PDF, Word, Excel, PowerPoint and OpenDocument files, and MP3 audio';
  function readMeta(b) {
    var h = lat(b, 0, 16);
    return Promise.resolve().then(function () {
      if (h.indexOf('\xff\xd8\xff') === 0) return parseJpeg(b);
      if (h.indexOf('\x89PNG\r\n\x1a\n') === 0) return parsePng(b);
      if (h.indexOf('RIFF') === 0 && h.substr(8, 4) === 'WEBP') return parseWebp(b);
      if (h.indexOf('GIF8') === 0) return parseGif(b);
      if (lat(b, 0, 1024).indexOf('%PDF-') >= 0) return parsePdf(b);
      if (h.indexOf('PK\x03\x04') === 0) return parseOffice(b);
      if (h.indexOf('ID3') === 0 || (b[0] === 0xFF && (b[1] & 0xE6) === 0xE2) || (b.length >= 128 && lat(b, b.length - 128, b.length - 125) === 'TAG')) return parseMp3(b);
      return { label: 'Unsupported file', groups: [], notes: ['Metadata can be read from ' + SUPPORTED + '.'], adds: [], unsupported: true };
    });
  }

  var I_META = '<path d="M14 3v5h5M6 3h9l5 5v13H6z"/><path d="M9 12h6M9 16h4"/><circle cx="16.5" cy="16.5" r="2.5"/>';
  var I_UPLOAD = '<path d="M12 16V4M7 9l5-5 5 5M5 20h14"/>';
  var I_TAG = '<path d="M3 12V4a1 1 0 0 1 1-1h8l9 9-9 9z"/><circle cx="7.5" cy="7.5" r="1.5"/>';
  var I_X = '<path d="M6 6l12 12M18 6 6 18"/>';
  var I_SWEEP = '<path d="M4 20h16M7 16l3-9 4 1.5-3 9M12 6.5l1-3.5 3 1-1 3.5"/>';
  var IMAGE_LABELS = /image$/;
  var INTRO = 'Drop a photo, PDF, Office document or MP3 to see its hidden metadata (camera, GPS location, author, software), edit it or remove it.';

  CK.registerTool('metadata', function (root, ctx) {
    var ui = CK.ui, el = CK.el, iconSvg = CK.iconSvg;

    root.appendChild(ui.head('File Metadata'));

    var cfg = ui.configPanel();
    var strip = ui.selStrip(I_META);
    strip.acts.appendChild(ui.iconBtn(CK.ui.IC.reset, 'Reset', doReset));
    cfg.appendChild(strip.strip);
    var grid = el('div', { class: 'cfg-grid' }), colL = el('div', { class: 'col' });
    var iccT = ui.toggle('Color profile', true), oriT = ui.toggle('Orientation', true), keepRow = el('div', { class: 'chip-row' });
    iccT.wrap.title = 'Keeps colors accurate'; oriT.wrap.title = 'Keeps photos the right way up';
    keepRow.appendChild(iccT.wrap); keepRow.appendChild(oriT.wrap);
    colL.appendChild(ui.field('Strip keeps', keepRow));
    grid.appendChild(colL); grid.appendChild(el('div', { class: 'col' }));
    cfg.appendChild(grid);
    root.appendChild(cfg);

    var io = ui.ioRow();
    // File panel: drop zone, as in File Checksum
    var inP = el('div', { class: 'panel io-p' });
    var hdr = el('div', { class: 'panel-hdr', html: iconSvg(CK.ui.IC.file, 12) + ' ' });
    hdr.appendChild(document.createTextNode('FILE'));
    var tb = el('span', { class: 'tb' }), picker = el('input', { type: 'file', style: 'display:none' });
    tb.appendChild(ui.iconBtn(I_UPLOAD, 'Choose file', function () { picker.click(); }));
    var clrBtn = ui.iconBtn(CK.ui.IC.clear, 'Clear', clearFile); tb.appendChild(clrBtn);
    hdr.appendChild(el('span', { class: 'fill' })); hdr.appendChild(tb);
    var drop = el('div', { class: 'ta cs-drop', tabindex: '0', role: 'button', 'aria-label': 'Choose a file' });
    inP.appendChild(hdr); inP.appendChild(drop); inP.appendChild(picker);

    var outP = el('div', { class: 'panel io-p' });
    var hdr2 = el('div', { class: 'panel-hdr', html: iconSvg(I_TAG, 12) + ' ' });
    hdr2.appendChild(document.createTextNode('METADATA'));
    var tb2 = el('span', { class: 'tb' });
    var cleanBtn = ui.iconBtn(I_SWEEP, 'Strip', function () { apply({ kind: 'clean' }, 'Stripped all metadata'); });
    var expBtn = ui.iconBtn(CK.ui.IC.out, 'Export', doExport), dlBtn = ui.iconBtn(CK.ui.IC.download, 'Download', doDownload);
    tb2.appendChild(cleanBtn); tb2.appendChild(expBtn); tb2.appendChild(dlBtn);
    hdr2.appendChild(el('span', { class: 'fill' })); hdr2.appendChild(tb2);
    var list = el('div', { class: 'mt-list' });
    var addBox = el('div', { class: 'mt-group mt-addbox' }); // pinned below the list, never scrolls away
    outP.appendChild(hdr2); outP.appendChild(list); outP.appendChild(addBox);
    io.appendChild(inP); io.appendChild(outP);
    root.appendChild(io);

    // orig: the file as chosen; cur: with the changes so far (what Download saves); history: for Undo
    var name = '', orig = null, cur = null, meta = null, history = [], busy = false, thumbUrl = null, gen = 0;

    function count() { return meta ? meta.groups.reduce(function (n, g) { return n + g.rows.length; }, 0) : 0; }
    function hasGps() { return meta && meta.groups.some(function (g) { return /GPS/.test(g.title) || g.rows.some(function (r) { return /GPS (latitude|longitude)/.test(r.label); }); }); }
    function changed() { return cur && cur !== orig; }

    function showDrop() {
      drop.innerHTML = '';
      if (thumbUrl) { URL.revokeObjectURL(thumbUrl); thumbUrl = null; }
      if (cur && meta && IMAGE_LABELS.test(meta.label)) {
        thumbUrl = URL.createObjectURL(new Blob([cur]));
        drop.appendChild(el('img', { class: 'mt-thumb', alt: '', src: thumbUrl }));
      } else drop.appendChild(el('span', { html: iconSvg(cur ? CK.ui.IC.file : I_UPLOAD, 26) }));
      var nm = el('span', { class: 'cs-name' });
      nm.textContent = cur ? name : 'Drop a file here, or click to choose';
      drop.appendChild(nm);
      if (cur) {
        var m = el('span', { class: 'cs-meta' }); m.textContent = (meta ? meta.label + ' · ' : '') + CK.fmtSize(cur.length) + (changed() ? ' · changed' : '');
        drop.appendChild(m);
        drop.appendChild(el('span', { class: 'cs-hint' }, busy ? 'Reading...' : 'Click or drop to choose another file'));
      }
      clrBtn.disabled = !cur;
    }
    function updateStrip() {
      if (!cur) { ui.setSel(strip, 'File Metadata', '', INTRO); return; }
      var n = count();
      ui.setSel(strip, meta ? meta.label : 'Reading...', n ? n + (n === 1 ? ' field' : ' fields') : '',
        (n ? n + ' metadata ' + (n === 1 ? 'field' : 'fields') : 'No metadata found') + (hasGps() ? ' · includes a GPS location' : '') +
        (changed() ? ' · changed: Download saves the new file' : ''));
    }
    function xBtn(label, fn) {
      var b = el('button', { class: 'mt-x', type: 'button', title: label, 'aria-label': label, html: iconSvg(I_X, 13) });
      b.addEventListener('click', fn);
      return b;
    }
    function renderList() {
      list.innerHTML = ''; addBox.innerHTML = ''; addBox.hidden = true;
      if (!meta) { var e = el('p', { class: 'mt-empty' }); e.textContent = cur ? 'Reading...' : 'The metadata of the file appears here.'; list.appendChild(e); return; }
      meta.notes.forEach(function (n) { var d = el('div', { class: 'mt-note', role: 'note' }); d.textContent = n; list.appendChild(d); });
      meta.groups.forEach(function (g) {
        var box = el('div', { class: 'mt-group' }), gh = el('div', { class: 'mt-gh' }), t = el('span');
        t.textContent = g.title; gh.appendChild(t);
        if (g.note) { var sub = el('span', { class: 'mt-sub' }); sub.textContent = g.note; gh.appendChild(sub); }
        gh.appendChild(el('span', { class: 'fill' }));
        if (g.ref) gh.appendChild(xBtn('Remove ' + g.title, function () { apply({ kind: 'group', ref: g.ref }, 'Removed ' + g.title); }));
        box.appendChild(gh);
        g.rows.forEach(function (r) {
          var row = el('div', { class: 'mt-row' }), k = el('span', { class: 'mt-k' }), v;
          k.textContent = r.label; row.appendChild(k);
          if (r.editable) {
            v = el('input', { class: 'inp mt-v', type: 'text', 'aria-label': r.label }); v.value = r.value;
            v.addEventListener('keydown', function (e) { if (e.key === 'Enter') v.blur(); if (e.key === 'Escape') { v.value = r.value; v.blur(); } });
            v.addEventListener('change', function () { var nv = v.value.trim(); if (nv !== r.value) apply({ kind: nv ? 'set' : 'remove', ref: r.ref, value: nv }, nv ? r.label + ' updated' : r.label + ' removed'); });
          } else { v = el('span', { class: 'mt-v' }); v.textContent = r.value; }
          row.appendChild(v);
          row.appendChild(r.ref ? xBtn('Remove ' + r.label, function () { apply({ kind: 'remove', ref: r.ref }, r.label + ' removed'); }) : el('span'));
          box.appendChild(row);
        });
        list.appendChild(box);
      });
      if (!meta.groups.length && !meta.unsupported) { var none = el('p', { class: 'mt-empty' }); none.textContent = 'No metadata found in this file.'; list.appendChild(none); }
      if (meta.adds.length) {
        var add = el('div', { class: 'mt-add' }), sel = ui.select(meta.adds.map(function (a) { return [a.key, a.label]; })), val = el('input', { class: 'inp', type: 'text', placeholder: 'Value', 'aria-label': 'Value of the new field' });
        var go = el('button', { class: 'eb', type: 'button' }, 'Add');
        function doAdd() { var v = val.value.trim(); if (!v) { ctx.toast('Type a value first', 'warn'); return; } apply({ kind: 'add', key: sel.value, value: v }, 'Field added'); }
        go.addEventListener('click', doAdd);
        val.addEventListener('keydown', function (e) { if (e.key === 'Enter') doAdd(); });
        add.appendChild(sel); add.appendChild(val); add.appendChild(go);
        var ah = el('div', { class: 'mt-gh' }); ah.appendChild(el('span', {}, 'Add a field'));
        addBox.appendChild(ah); addBox.appendChild(add); addBox.hidden = false;
      }
    }
    function render() {
      cleanBtn.disabled = expBtn.disabled = !meta || !count();
      dlBtn.disabled = !cur;
      showDrop(); updateStrip(); renderList();
    }

    // Reads cur and shows what it holds
    function read() {
      var g = ++gen;
      meta = null; render();
      return readMeta(cur).then(function (m) { if (g === gen) { meta = m; render(); } }, function (e) {
        if (g !== gen) return;
        meta = { label: 'Unreadable file', groups: [], notes: [e.message || 'This file could not be read.'], adds: [], unsupported: true }; render();
      });
    }
    function apply(op, msg) {
      if (!meta || !meta.apply || busy) return Promise.resolve();
      if (op.kind === 'clean') { op.keepIcc = iccT.cb.checked; op.keepOrient = oriT.cb.checked; }
      busy = true;
      var prev = cur;
      return Promise.resolve().then(function () { return meta.apply(op); }).then(function (nb) {
        history.push(prev); cur = nb; return read();
      }).then(function () {
        var kept = op.kind === 'clean' ? [].concat.apply([], meta.groups.map(function (g) { return g.rows.map(function (r) { return r.label; }); })).join(', ') : '';
        ctx.toast(msg + (kept ? ' (kept: ' + kept + ')' : ''), 'success', { label: 'Undo', fn: undo });
      }, function (e) { ctx.toast(e.message, 'error'); renderList(); }).then(function () { busy = false; showDrop(); });
    }
    function undo() { if (!history.length) return; cur = history.pop(); read(); ctx.toast('Restored', 'success'); }

    function loadFile(f) {
      if (!f) return;
      f.arrayBuffer().then(function (buf) { name = f.name; orig = cur = new Uint8Array(buf); history = []; read(); },
        function () { ctx.toast('Could not read the file (it may be too large for the browser)', 'error'); });
      picker.value = '';
    }
    function clearFile() { gen++; name = ''; orig = cur = meta = null; history = []; render(); }
    // Starts over: no file, both switches on. The returned function is the Undo (see ui.withUndo)
    function doReset() {
      var was = { name: name, orig: orig, cur: cur, history: history };
      iccT.cb.checked = oriT.cb.checked = true; clearFile();
      return function () { name = was.name; orig = was.orig; cur = was.cur; history = was.history; if (cur) read(); };
    }
    function outName() { var m = /^(.*?)(\.[^.]*)?$/.exec(name || 'file'); return m[1] + (changed() ? '-edited' : '') + (m[2] || ''); }
    function doDownload() { if (cur) CK.download(cur, outName(), 'application/octet-stream'); }
    function doExport() {
      if (!meta) return;
      var out = { file: name, type: meta.label, size: cur.length, metadata: {} };
      meta.groups.forEach(function (g) { var o = out.metadata[g.title] = out.metadata[g.title] || {}; g.rows.forEach(function (r) { o[r.label] = r.value; }); });
      CK.download(JSON.stringify(out, null, 2), (name || 'file').replace(/\.[^.]*$/, '') + '-metadata.json', 'application/json');
    }

    picker.addEventListener('change', function () { loadFile(picker.files[0]); });
    drop.addEventListener('click', function () { picker.click(); });
    drop.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); picker.click(); } });
    function hasFiles(e) { return e.dataTransfer && [].indexOf.call(e.dataTransfer.types || [], 'Files') >= 0; }
    io.addEventListener('dragover', function (e) { if (hasFiles(e)) { e.preventDefault(); drop.classList.add('drag'); } });
    io.addEventListener('dragleave', function () { drop.classList.remove('drag'); });
    io.addEventListener('drop', function (e) { if (!hasFiles(e)) return; e.preventDefault(); drop.classList.remove('drag'); loadFile(e.dataTransfer.files[0]); });
    io.addEventListener('paste', function (e) { var f = e.clipboardData && e.clipboardData.files && e.clipboardData.files[0]; if (f) { e.preventDefault(); loadFile(f); } });

    render();
  });
})();
