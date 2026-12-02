/*
   ui.js - shared UI builders for CyberKitchen tools
   Composes the standard tool layout (head, config strip, picker, I/O panels with Format,
   copy, paste, clear and download) from the design-system classes in dashboard.css.
   Depends on core.js (CK).
*/
CK.ui = (function () {
  'use strict';
  var el = CK.el, iconSvg = CK.iconSvg;

  // Icons (inner SVG paths) shared by the panels and by tools' action buttons
  var IC = {
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
    paste: '<rect x="8" y="3" width="8" height="4" rx="1"/><path d="M8 5H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2"/>',
    clear: '<path d="M4 7h16M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2M6 7l1 13a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-13"/>',
    download: '<path d="M12 3v12M7 10l5 5 5-5M5 21h14"/>',
    format: '<path d="M3 6h18M9 12h12M9 18h12M3 10l3 2-3 2"/>',
    reset: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5"/>',
    share: '<path d="M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1"/>',
    swap: '<path d="M8 3 4 7l4 4M4 7h16M16 21l4-4-4-4M20 17H4"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    shuffle: '<path d="M18 4l3 3-3 3M21 7H8a4 4 0 0 0-4 4M6 20l-3-3 3-3M3 17h12a4 4 0 0 0 4-4"/>',
    detect: '<path d="m12 3 1.9 4.6L18 9l-4.1 1.4L12 15l-1.9-4.6L6 9l4.1-1.4zM19 15l.9 2.1L22 18l-2.1.9L19 21l-.9-2.1L16 18l2.1-.9z"/>',
    out: '<path d="M4 7h16M4 12h16M4 17h10"/>',
    hash: '<path d="M4 9h16M4 15h16M10 3 8 21M16 3l-2 18"/>',
    file: '<path d="M14 3v5h5M6 3h9l5 5v13H6z"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="M10.8 12.2 20 3M17 6l3 0 0 3M14 9l2 2"/>'
  };

  function head(label) {
    var h = el('div', { class: 'tool-head' });
    // Menu toggle: shares the title line, shown only on small screens (see .nav-open)
    var menu = el('button', { class: 'nav-open', title: 'Menu', 'aria-label': 'Open menu' });
    menu.innerHTML = iconSvg('<path d="M3 6h18M3 12h18M3 18h18"/>', 16);
    menu.addEventListener('click', function () { document.body.classList.toggle('drawer-open'); });
    h.appendChild(menu);
    var h1 = el('h1'); h1.textContent = label; h.appendChild(h1);
    return h;
  }

  var RUN_KEY = /Mac|iPhone|iPad/.test(navigator.platform || '') ? '⌘+Enter' : 'Ctrl+Enter';

  /* Snapshot every field in a tool; the returned function puts them back.
     Selects and switches are restored first, then text, and each fires the
     event a user edit would, so the tool re-syncs its own state. */
  function snapshot(scope) {
    var els = [].slice.call(scope.querySelectorAll('select, input, textarea')).filter(function (e) { return e.type !== 'file'; });
    var vals = els.map(function (e) { return e.type === 'checkbox' ? e.checked : e.value; });
    var order = els.map(function (e, i) { return i; }).sort(function (a, b) { return rank(els[a]) - rank(els[b]); });
    function rank(e) { return e.tagName === 'SELECT' ? 0 : e.type === 'checkbox' ? 1 : 2; }
    return function restore() {
      order.forEach(function (i) {
        var e = els[i];
        if (e.type === 'checkbox') { if (e.checked !== vals[i]) { e.checked = vals[i]; e.dispatchEvent(new Event('change', { bubbles: true })); } }
        else if (e.value !== vals[i]) { e.value = vals[i]; e.dispatchEvent(new Event(e.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true })); }
      });
    };
  }
  // Reset discards everything, so every tool's Reset gets an Undo (panel Clear has its own)
  var UNDOABLE = { Reset: 'Reset complete' };
  function withUndo(btn, fn, msg) {
    return function (e) {
      var scope = btn.closest('.tool');
      if (!scope) return fn(e);
      var restore = snapshot(scope), r = fn(e);
      // fn may return its own restore for state that is not in a field (a loaded file)
      CK.toast(msg, 'success', { label: 'Undo', fn: function () { restore(); if (typeof r === 'function') r(); CK.toast('Restored', 'success'); } });
      return r;
    };
  }

  function iconBtn(inner, label, onClick) {
    var b = el('button', { class: 'ib', title: label, 'aria-label': label });
    b.innerHTML = iconSvg(inner, 15) + '<span class="lbl"></span>';
    b.querySelector('.lbl').textContent = label;
    if (onClick) b.addEventListener('click', UNDOABLE[label] ? withUndo(b, onClick, UNDOABLE[label]) : onClick);
    return b;
  }

  /* Selected-item strip with an actions area.
     Returns { strip, name, badge, desc, acts } */
  function selStrip(iconInner) {
    var strip = el('div', { class: 'cfg-strip' });
    var sel = el('div', { class: 'sel' });
    var ico = el('div', { class: 'sel-ico', html: iconSvg(iconInner, 17) });
    var txt = el('div', { class: 'sel-txt' });
    var name = el('span', { class: 'sel-name' });
    var nmText = el('span');
    var badge = el('span', { class: 'badge' });
    name.appendChild(nmText); name.appendChild(badge);
    var desc = el('span', { class: 'sel-desc' });
    txt.appendChild(name); txt.appendChild(desc);
    sel.appendChild(ico); sel.appendChild(txt);
    var acts = el('div', { class: 'acts' });
    strip.appendChild(sel); strip.appendChild(acts);
    return { strip: strip, nmText: nmText, badge: badge, desc: desc, acts: acts };
  }

  function setSel(refs, label, badge, desc) {
    refs.nmText.textContent = label + ' ';
    refs.badge.textContent = badge || '';
    refs.badge.style.display = badge ? '' : 'none';
    refs.desc.textContent = desc || '';
  }

  /* Grouped picker grid.
     groups: [{ label, items:[{id,label,title}] }]
     Returns { el, setActive(id) } */
  function picker(groups, onSelect) {
    var wrap = el('div', { class: 'picker' });
    var byId = {};
    groups.forEach(function (g) {
      wrap.appendChild(el('span', { class: 'pk-label' }, g.label));
      var grid = el('div', { class: 'pk-grid' });
      g.items.forEach(function (it) {
        var b = el('button', { class: 'eb', 'data-id': it.id, title: it.title || it.label });
        b.textContent = it.label;
        b.addEventListener('click', function () { onSelect(it.id); });
        byId[it.id] = b;
        grid.appendChild(b);
      });
      wrap.appendChild(grid);
    });
    return {
      el: wrap,
      setActive: function (id) {
        Object.keys(byId).forEach(function (k) { byId[k].classList.toggle('active', k === id); });
      }
    };
  }

  /* Pretty-print JSON, XML or HTML; returns { text, kind } or throws with a readable message */
  var VOID_TAGS = /^(area|base|br|col|embed|hr|img|input|link|meta|param|source|track|wbr)$/i;
  function formatText(src) {
    var s = src.trim();
    if (!s) throw new Error('Nothing to format');
    if (/^[\[{]/.test(s)) {
      try { return { text: JSON.stringify(JSON.parse(s), null, 2), kind: 'JSON' }; }
      catch (e) { throw new Error('Invalid JSON: ' + e.message); }
    }
    if (s.charAt(0) === '<') return formatMarkup(s);
    throw new Error('Format works on JSON, XML and HTML');
  }
  function formatMarkup(s) {
    var html = /<!doctype\s+html|<html[\s>]/i.test(s) || (!/^<\?xml/i.test(s) && /<(head|body|div|span|p|a|ul|ol|li|table|br|img|script|style)[\s>\/]/i.test(s));
    // Raw blocks (script, style, pre, textarea) stay as written; comments, doctype, processing instructions, tags, text
    var tokens = s.match(/<(script|style|pre|textarea)\b[^>]*>[\s\S]*?<\/\1\s*>|<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<![^>]*>|<\?[\s\S]*?\?>|<\/?[A-Za-z][^>]*>|[^<]+/gi) || [];
    var out = [], depth = 0;
    function line(t) { out.push(new Array(depth + 1).join('  ') + t); }
    function nameOf(t) { var m = /^<\/?([A-Za-z][\w:.-]*)/.exec(t); return m ? m[1] : ''; }
    function opens(t) { return /^<[A-Za-z]/.test(t) && !/\/\s*>$/.test(t) && !(html && VOID_TAGS.test(nameOf(t))); }
    for (var i = 0; i < tokens.length; i++) {
      var t = tokens[i], text = t.trim();
      if (!text) continue;
      if (t.charAt(0) !== '<') { line(text.replace(/\s+/g, ' ')); continue; }
      if (/^<\//.test(t)) { depth = Math.max(0, depth - 1); line(t); continue; }
      if (opens(t) && !/^<(script|style|pre|textarea)\b/i.test(t)) {
        // Short elements stay on one line: <p>Hi</p>, <b></b>
        var nx = tokens[i + 1] || '', close = '</' + nameOf(t);
        if (nx.indexOf(close) === 0) { line(t + nx); i++; continue; }
        if (nx.charAt(0) !== '<' && (tokens[i + 2] || '').indexOf(close) === 0 && nx.indexOf('\n') < 0) { line(t + nx.trim() + tokens[i + 2]); i += 2; continue; }
        line(t); depth++; continue;
      }
      line(t);
    }
    return { text: out.join('\n'), kind: html ? 'HTML' : 'XML' };
  }

  /* Text I/O panel with a header toolbar.
     cfg: { title, icon, placeholder, readonly, downloadName, onInput,
            primary:{label,cls,onClick}, actions:['copy','paste','clear','download'] }
     Returns { panel, ta } */
  function textPanel(cfg) {
    cfg = cfg || {};
    var panel = el('div', { class: 'panel io-p' });
    var hdr = el('div', { class: 'panel-hdr' });
    if (cfg.icon) hdr.innerHTML = iconSvg(cfg.icon, 12) + ' ';
    hdr.appendChild(document.createTextNode(cfg.title || ''));
    var fill = el('span', { class: 'fill' });
    var tb = el('span', { class: 'tb' });
    var ta = el('textarea', { class: 'ta' });
    if (cfg.placeholder) ta.placeholder = cfg.placeholder;
    if (cfg.readonly) ta.readOnly = true;
    var fire = function () { if (cfg.onInput) cfg.onInput(); };
    var prims = cfg.primaries || (cfg.primary ? [cfg.primary] : []);
    var primBtns = [], busy = false;
    prims.forEach(function (pr, i) {
      var p = el('button', { class: 'prim ' + (pr.cls || '') });
      p.textContent = pr.label;
      if (i === 0) p.title = pr.label + ' (' + RUN_KEY + ')';
      function done() { busy = false; p.classList.remove('busy'); p.removeAttribute('aria-busy'); applyGate(); }
      p.addEventListener('click', function () {
        if (busy) return;
        var r = pr.onClick();
        // If the handler is async (returns a promise), lock the primaries and show a spinner until it settles
        if (r && typeof r.then === 'function') { busy = true; p.classList.add('busy'); p.setAttribute('aria-busy', 'true'); applyGate(); r.then(done, done); }
      });
      primBtns.push(p); tb.appendChild(p);
    });
    var gated = []; // buttons that need content: locked until the panel has some
    // Every panel with a toolbar can pretty-print JSON, XML and HTML in place
    if ((cfg.actions || []).length) {
      var fmB = iconBtn(IC.format, 'Format', function () {
        try { var r = formatText(ta.value); ta.value = r.text; ta.dispatchEvent(new Event('input', { bubbles: true })); CK.toast('Formatted as ' + r.kind, 'success'); }
        catch (e) { CK.toast(e.message, 'error'); }
      });
      gated.push(fmB); tb.appendChild(fmB);
    }
    (cfg.actions || []).forEach(function (a) {
      if (a === 'copy') { var cpB = iconBtn(IC.copy, 'Copy', function () { CK.copy(ta.value); }); gated.push(cpB); tb.appendChild(cpB); }
      else if (a === 'paste') tb.appendChild(iconBtn(IC.paste, 'Paste', function () {
        CK.paste().then(function (t) { if (t != null) { ta.value = t; fire(); } });
      }));
      else if (a === 'clear') tb.appendChild(iconBtn(IC.clear, 'Clear', function () {
        var was = ta.value; if (!was) return;
        ta.value = ''; fire();
        CK.toast('Cleared', 'success', { label: 'Undo', fn: function () { ta.value = was; fire(); } });
      }));
      else if (a === 'download') { var dlB = iconBtn(IC.download, 'Download', function () { CK.download(ta.value, cfg.downloadName || 'output.txt'); }); gated.push(dlB); tb.appendChild(dlB); }
    });
    hdr.appendChild(fill); hdr.appendChild(tb);
    var count = el('span', { class: 'char-count' });
    panel.appendChild(hdr); panel.appendChild(ta); panel.appendChild(count);
    var contentSubs = []; // notified on any content change (typed or programmatic)
    function applyGate() {
      var empty = ta.value.length === 0;
      for (var i = 0; i < gated.length; i++) gated[i].disabled = empty;
      // Primaries lock while an async op is pending, and (for input panels) while there is no input.
      // Generators have a read-only panel, so only the busy state locks their Generate button.
      for (var j = 0; j < primBtns.length; j++) primBtns[j].disabled = busy || (!cfg.readonly && empty);
    }
    function updateCount() {
      if (ta._vfGroup) CK.clearVerify.apply(null, ta._vfGroup); // the verified content changed
      var n = ta.value.length;
      count.textContent = n.toLocaleString() + (n === 1 ? ' char' : ' chars');
      applyGate();
      for (var s = 0; s < contentSubs.length; s++) contentSubs[s]();
    }
    ta.addEventListener('input', updateCount);
    // Keep the count in sync when a tool assigns ta.value programmatically
    var vd = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
    Object.defineProperty(ta, 'value', { configurable: true, get: function () { return vd.get.call(ta); }, set: function (v) { vd.set.call(ta, v); updateCount(); } });
    if (cfg.onInput) ta.addEventListener('input', cfg.onInput);
    // Ctrl/Cmd+Enter runs this panel's main action, else the tool's first available one
    ta.addEventListener('keydown', function (e) {
      if (e.key !== 'Enter' || !(e.ctrlKey || e.metaKey)) return;
      var scope = panel.closest('.tool') || panel;
      var p = primBtns.filter(function (b) { return !b.disabled; })[0] || scope.querySelector('.prim:not(:disabled)');
      if (p) { e.preventDefault(); p.click(); }
    });
    updateCount();
    return { panel: panel, ta: ta, onContent: function (fn) { contentSubs.push(fn); } };
  }

  // Swap: the output becomes the new input
  function swap(inP, outP) { inP.ta.value = outP.ta.value; outP.ta.value = ''; CK.toast('Output moved to input', 'success'); }

  function ioRow(oneCol) { return el('div', { class: 'io' + (oneCol ? ' io-1col' : '') }); }

  function configPanel() { return el('div', { class: 'panel config' }); }

  /* A labelled field row (label + control) */
  function field(labelText, control) {
    var f = el('div', { class: 'field' });
    var l = el('label'); l.textContent = labelText;
    f.appendChild(l); f.appendChild(control);
    return f;
  }

  /* <select> from [{value,label}], [[value,label]] or ['a','b']; onChange(value).
     An item { group: 'Heading', items: [...] } becomes a headed group (<optgroup>). */
  function select(items, onChange, current) {
    var s = el('select', { class: 'inp' });
    function add(parent, it) {
      if (it && it.group) { var g = el('optgroup', { label: it.group }); it.items.forEach(function (x) { add(g, x); }); parent.appendChild(g); return; }
      if (Array.isArray(it)) it = { value: it[0], label: it[1] };
      var v = it.value != null ? it.value : it, t = it.label != null ? it.label : it;
      var o = el('option'); o.value = v; o.textContent = t; parent.appendChild(o);
    }
    items.forEach(function (it) { add(s, it); });
    if (current != null) s.value = current;
    if (onChange) s.addEventListener('change', function () { onChange(s.value); });
    return s;
  }
  /* Keep a key / IV / salt field's value when its format dropdown changes: the same bytes are rewritten
     in the new format (UTF-8 <-> Hexadecimal <-> Base64). Text that is not valid in the old format is
     left as typed. codec { read(text, fmt) -> bytes, write(bytes, fmt) -> text } covers other formats. */
  function linkFormat(inp, sel, codec) {
    var read = codec ? codec.read : function (t, f) { return CK.textBytes(t, f); };
    var write = codec ? codec.write : function (b, f) { return f === 'hex' ? CK.toHex(b) : f === 'base64' ? CK.b64(b) : new TextDecoder('utf-8', { fatal: true }).decode(b); };
    var prev = sel.value;
    function remember() { prev = sel.value; }
    // The tool may set the format in code (Reset, share links); the value seen on focus is the one being left
    sel.addEventListener('focus', remember); sel.addEventListener('pointerdown', remember);
    sel.addEventListener('change', function () {
      var next = sel.value, v = inp.value.trim(), b = null;
      if (v && prev !== next) {
        try { b = read(v, prev); } catch (e) { b = null; }
        if (b && b.length) {
          try { inp.value = write(b, next); } catch (e) {
            sel.value = prev; CK.toast('This value is not valid ' + (next === 'utf8' ? 'UTF-8 text' : next) + ': clear the field first to type a new one in that format', 'warn'); return;
          }
          inp.dispatchEvent(new Event('input', { bubbles: true }));
        }
      }
      remember();
    });
  }
  /* Items for select(), grouped under headings: groupOf(x) names the heading, item(x) gives [value, label].
     Headings follow `order` when given, else the order they first appear in. */
  function grouped(list, groupOf, item, order) {
    var names = (order || []).slice(), map = {};
    list.forEach(function (x) { var g = groupOf(x); if (names.indexOf(g) < 0) names.push(g); (map[g] = map[g] || []).push(item(x)); });
    return names.filter(function (g) { return map[g]; }).map(function (g) { return { group: g, items: map[g] }; });
  }

  /* A labelled toggle switch; onChange(checked) */
  function toggle(labelText, checked, onChange) {
    var wrap = el('label', { class: 'switch' });
    var cb = el('input', { type: 'checkbox' }); cb.checked = !!checked;
    wrap.appendChild(cb); wrap.appendChild(el('span', { class: 'track' })); wrap.appendChild(el('span', {}, labelText));
    if (onChange) cb.addEventListener('change', function () { onChange(cb.checked); });
    return { wrap: wrap, cb: cb };
  }

  return {
    IC: IC, head: head, iconBtn: iconBtn,
    selStrip: selStrip, setSel: setSel, picker: picker,
    textPanel: textPanel, swap: swap, ioRow: ioRow, configPanel: configPanel, field: field,
    select: select, grouped: grouped, linkFormat: linkFormat, formatText: formatText, toggle: toggle
  };
})();
