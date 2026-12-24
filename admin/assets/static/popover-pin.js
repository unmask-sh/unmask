// popover-pin.js — shared popover pin/drag/collapse implementation across all admin pages.
//
// Exposes:
//   window.popoverPin.install(primary)
//     primary is the base popup element (= carries the [data-popover] attribute; a transient
//     popover shown on hover).  Click-pinning generates a clone under the body with a 3-button
//     toolbar: drag handle + collapse toggle + close.  Multi-pin is supported (= multiple pins
//     on the same page are fine).
//
//   Returned object:
//     showHover(html, x, y)       : display the transient popover (= primary) for hover
//     hideHover()                 : hide the transient popover
//     hasPinFor(trigger)          : whether there's a pinned clone for this trigger element
//     handleClick(html, x, y, trg, customTitle?): click toggle (= close if pinned, otherwise pin).
//                                                 Returns the pinned clone; nothing when it closed one.
//                                                 customTitle overrides the title-bar text that
//                                                 would otherwise be auto-extracted from trg's
//                                                 closest <th> / <h1-h6> ancestor.
//
//   Esc key closes all pinned popovers at once.
//
// CSS lives in a separate file (= popover-pin.css).  [data-popover]-family elements combine
// per-page styling with the additional CSS in this file.

// padding-top reserved for tools when pinned (= px).  Matches the CSS:
//   [data-popover].is-pinned { padding-top: 1.85rem }  (= 1.25rem more than hover's .6rem)
// converted to px (= 20px at 16px base).  Offset the clone upward from the hover popover's
// position so the content's visual location stays put while it "grows upward".
window.POPOVER_PIN_TOP_SHIFT_PX = 20;

// What a screen reader says of a pinned popover's buttons, in the page's
// language: from the <script> tag, like the command chip's words below.
window._popoverText = window._popoverText || (function(){
  var s = document.currentScript, d = (s && s.dataset) || {};
  return { copy: d.txtPopCopy || 'copy', collapse: d.txtPopCollapse || 'collapse',
    close: d.txtPopClose || 'close', icon: d.txtPopIcon || 'double-click to close' };
})();

// clampToViewport: shared helper.  Given a desired anchor (x, y) in page coords
// and the popover's measured (w, h), return adjusted (x, y) so the popover
// stays inside the viewport with an 8 px margin.  Bottom-overflow first tries
// flipping above the anchor; falls back to clamping when flipping also overflows.
window.popoverClampToViewport = window.popoverClampToViewport || function(x, y, w, h){
  var vw = document.documentElement.clientWidth;
  var vh = document.documentElement.clientHeight;
  var sx = window.scrollX, sy = window.scrollY;
  var ax = x + 12, ay = y + 12;
  if (ax + w > sx + vw - 8) {
    ax = Math.max(sx + 8, sx + vw - w - 8);
  }
  if (ay + h > sy + vh - 8) {
    var flipped = y - h - 12;
    if (flipped >= sy + 8) {
      ay = flipped;
    } else {
      ay = Math.max(sy + 8, sy + vh - h - 8);
    }
  }
  return { x: ax, y: ay };
};

// contentOverflows: does el's content run wider than the box shows?
//
// NOT scrollWidth - clientWidth: table cells cannot be scroll containers in
// Gecko, so in Firefox a td's scrollWidth equals its clientWidth no matter how
// far the text runs past the ellipsis -- every truncation check built on that
// difference reads "fits" and the popovers it gates never open.  Both values
// are also rounded integers, so even in Chromium a cell overflowing by a
// fraction of a pixel shows an ellipsis the check cannot see.
//
// A Range measures the laid-out content itself, fractionally, in every
// engine; the box side subtracts padding and border from the border-box rect
// the same way.  0.5px of slack absorbs rounding.
window.popoverContentOverflows = window.popoverContentOverflows || function(el){
  var r = document.createRange();
  r.selectNodeContents(el);
  var w = r.getBoundingClientRect().width;
  if (!w) return false;
  var cs = getComputedStyle(el);
  var avail = el.getBoundingClientRect().width
    - (parseFloat(cs.paddingLeft) || 0) - (parseFloat(cs.paddingRight) || 0)
    - (parseFloat(cs.borderLeftWidth) || 0) - (parseFloat(cs.borderRightWidth) || 0);
  return w - avail > 0.5;
};

window.popoverPin = window.popoverPin || (function(){
  // helper that builds the tools (= top-right action buttons).
  // [drag handle] [collapse toggle] [close].  drag uses mousedown to move the popover.
  // collapse toggles the popover-collapsed class.
  // raiseToFront re-appends the clone to its parent so its DOM-tail position
  // wins the stacking contest against other pinned clones at the same
  // z-index.  Triggered by mousedown anywhere on the clone (= title bar,
  // body, hint line) so clicking a popover always brings it forward like
  // a real window.  No-op when the clone is already last.
  function raiseToFront(clone){
    var p = clone.parentNode;
    if (!p) return;
    if (p.lastElementChild === clone) return;
    p.appendChild(clone);
  }
  function attachRaiseOnFocus(clone){
    // Capture phase so the raise happens before drag / button handlers run.
    // mousedown (not click) so the focus order is set before a potential
    // text selection / drag starts.
    clone.addEventListener('mousedown', function(){ raiseToFront(clone); }, true);
  }
  // Exposed for the info-tip flavor below.
  window._popoverRaiseToFront = raiseToFront;
  window._popoverAttachRaiseOnFocus = attachRaiseOnFocus;
  // attachDragToBar wires the Windows-style title-bar drag: mousedown anywhere
  // on the bar (except on a child <button>) starts the drag.  Hoisted so both
  // the popoverPin clone and the info-tip clone use the same teardown path.
  function attachDragToBar(bar, clone){
    bar.addEventListener('mousedown', function(e){
      // Let clicks on the action buttons (collapse / close) through.
      if (e.target.closest('button')) return;
      e.preventDefault();
      var rect = clone.getBoundingClientRect();
      var sx = e.clientX, sy = e.clientY;
      var ox = rect.left + window.scrollX, oy = rect.top + window.scrollY;
      function onMove(ev){
        clone.style.left = (ox + ev.clientX - sx) + 'px';
        clone.style.top  = (oy + ev.clientY - sy) + 'px';
      }
      function onUp(){
        document.removeEventListener('mousemove', onMove);
        document.removeEventListener('mouseup', onUp);
      }
      document.addEventListener('mousemove', onMove);
      document.addEventListener('mouseup', onUp);
    });
  }
  // extractVisibleText returns the user-visible text of an element, skipping
  // hidden / chrome / sibling-help nodes so a heading like
  //   <h1>honeypot <button class="ua-help-trigger">?</button>
  //       <script type="text/html">long help body...</script>
  //       <a class="settings-tab-preview">live preview ↗</a></h1>
  // resolves to just "honeypot".  Operates on a deep clone so the live DOM
  // is untouched.
  function extractVisibleText(el){
    if (!el || !el.cloneNode) return '';
    var c = el.cloneNode(true);
    var hidden = c.querySelectorAll(
      'script, style, template, ' +              // not visible
      '.ua-help-trigger, .info-tip, .info-popup, ' + // the trigger itself + its hover popup
      '.settings-tab-preview, ' +                 // settings.html: live-preview link sits inside h1
      '.added, .new-badge, .badge, ' +            // version chips / "new" markers
      '[hidden]'
    );
    hidden.forEach(function(n){ n.remove(); });
    return (c.textContent || '').replace(/\s+/g, ' ').trim();
  }
  // Cap title text so a paragraph never lands in the title bar.
  function capTitle(text){
    if (!text) return '';
    if (text.length > 60) return text.slice(0, 60).trim() + '…';
    return text;
  }
  // TITLE_ANCHORS: the labelling contexts a `?` can sit in, nearest first
  // -- prefer narrow, label-only ancestors before falling back to broader
  // containers.  Most forms in settings.html wrap the label + `?` pair in a
  // small `.field-label` row separate from the input + unit hint, so
  // checking that class before `.field` keeps the title focused on the label
  // and out of the "seconds (= 0 for forever, ...)" hint text that lives
  // below it.  `.label` is a tile's name row (the dashboard's KPI tiles, the
  // realtime strip): without it those pins had no title (2026-10-18).
  var TITLE_ANCHORS = 'h1,h2,h3,h4,h5,h6, legend, th, label, .label, .field-label, .field, .bcd-card';
  window._popoverTitleAnchors = TITLE_ANCHORS;
  // titleFromTrigger climbs from the `?` button up to the nearest labelling
  // context (TITLE_ANCHORS).
  function titleFromTrigger(trigger){
    if (!trigger || !trigger.closest) return '';
    var anchor = trigger.closest(TITLE_ANCHORS);
    if (!anchor) return '';
    return capTitle(extractVisibleText(anchor));
  }
  // Exposed for the info-tip flavor below.
  window._popoverExtractVisibleText = extractVisibleText;
  window._popoverCapTitle = capTitle;
  // Shared clipboard handler attached to the title-bar copy button.  Pulls
  // the visible body text (= textContent, so embedded HTML / <code> markup
  // becomes plain) and writes it via the async Clipboard API.  Falls back to
  // an old-school `document.execCommand('copy')` path on browsers that block
  // navigator.clipboard outside a user gesture or over plain HTTP.
  function copyCloneBody(clone, btn){
    var body = clone.querySelector('.popover-body');
    if (!body) return;
    var text = (body.innerText || body.textContent || '').trim();
    if (!text) return;
    function flashOk(){
      var prev = btn.textContent;
      btn.textContent = '✓';
      btn.classList.add('popover-copy-ok');
      // In addition to the icon swap, float a small "copied" chip below the
      // title bar so the action is confirmed in plain words for visitors who
      // don't recognise the ❐ → ✓ glyph swap.  Anchored to the clone so the
      // pill follows the popover if dragged mid-fade.
      var existing = clone.querySelector('.popover-copied-toast');
      if (existing && existing.parentNode) existing.parentNode.removeChild(existing);
      var toast = clone.ownerDocument.createElement('span');
      toast.className = 'popover-copied-toast';
      // The same word the command's ❐ uses (cmd.copied, in the page's language).
      toast.textContent = (window._cmdCopyText && window._cmdCopyText.copied) || 'copied';
      clone.appendChild(toast);
      requestAnimationFrame(function(){ toast.classList.add('is-visible'); });
      setTimeout(function(){
        btn.textContent = prev;
        btn.classList.remove('popover-copy-ok');
        toast.classList.remove('is-visible');
        setTimeout(function(){
          if (toast.parentNode) toast.parentNode.removeChild(toast);
        }, 200);
      }, 900);
    }
    if (navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(text).then(flashOk, function(){
        // Promise rejection (e.g. permission denied) → fall through to legacy.
        legacyCopy(text, flashOk);
      });
      return;
    }
    legacyCopy(text, flashOk);
  }
  function legacyCopy(text, onOk){
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      onOk();
    } catch (_){}
  }
  function buildTools(clone, onClose, title){
    var tools = document.createElement('div');
    tools.className = 'popover-tools';
    attachDragToBar(tools, clone);
    var icon = document.createElement('span');
    icon.className = 'popover-icon';
    icon.setAttribute('aria-label', window._popoverText.icon);
    icon.setAttribute('role', 'button');
    icon.setAttribute('tabindex', '0');
    icon.textContent = 'ⓘ';
    // Windows-style "double-click the app icon to close".  Use
    // stopImmediatePropagation so the title bar's dblclick-to-collapse
    // handler never runs in any browser regardless of listener ordering.
    icon.addEventListener('dblclick', function(e){
      e.preventDefault();
      e.stopImmediatePropagation();
      if (typeof onClose === 'function') onClose();
    });
    tools.appendChild(icon);
    if (title){
      var t = document.createElement('span');
      t.className = 'popover-title';
      // A Node title is adopted as-is.  Callers whose title carries rendered
      // markup (the hunt log's UA summary, which includes its platform glyph
      // and an <svg> browser mark) pass a clone of the element they already
      // rendered, so nothing is parsed from a string -- textContent would
      // silently drop the icons, and innerHTML would turn this into a sink
      // fed by a UA-derived value.
      if (typeof title === 'object' && title.nodeType) {
        t.appendChild(title);
      } else {
        t.textContent = title;
      }
      tools.appendChild(t);
    }
    // copy-to-clipboard
    var copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'popover-copy';
    copy.setAttribute('aria-label', window._popoverText.copy);
    copy.textContent = '❐';
    copy.addEventListener('click', function(e){
      e.preventDefault(); e.stopPropagation();
      copyCloneBody(clone, copy);
    });
    tools.appendChild(copy);
    // collapse toggle.  Shared with the bar's dblclick handler below so the
    // button glyph stays in sync no matter which path collapsed the popover.
    var col = document.createElement('button');
    col.type = 'button';
    col.className = 'popover-collapse';
    col.setAttribute('aria-label', window._popoverText.collapse);
    col.textContent = '▾';
    function toggleCollapse(){
      // Freeze the rendered width on the way down so the bar doesn't snap
      // back to the popover's natural narrow size once the body is hidden.
      // Keep the frozen width on expand too: the user's collapse-and-restore
      // cycle should preserve whatever horizontal footprint they last had
      // (manual resize or initial render).  Also clear the inline `height`
      // that attachResize sets: a regular inline declaration is treated as
      // an author-normal rule, and Chromium currently lets it beat the
      // `height: 1.85rem !important` collapse rule — clearing the inline
      // value lets the CSS shrink the popover down to the toolbar height.
      var willCollapse = !clone.classList.contains('popover-collapsed');
      if (willCollapse){
        clone.style.width = clone.getBoundingClientRect().width + 'px';
        clone._popoverPrevHeight = clone.style.height;
        clone.style.height = '';
      } else {
        clone.style.height = clone._popoverPrevHeight || '';
        clone._popoverPrevHeight = null;
      }
      var on = clone.classList.toggle('popover-collapsed');
      col.textContent = on ? '▸' : '▾';
    }
    col.addEventListener('click', function(e){
      e.preventDefault(); e.stopPropagation();
      toggleCollapse();
    });
    tools.appendChild(col);
    // Windows-style title-bar shortcut: double-click anywhere on the bar
    // (except a button or the icon) toggles collapse.  Same code path as
    // the collapse button so the chevron glyph flips correctly.  The icon
    // exclusion exists so the icon's own "dblclick to close" gesture
    // never gets shadowed by collapse-toggle on browsers where bubble
    // ordering differs.
    tools.addEventListener('dblclick', function(e){
      if (e.target.closest('button')) return;
      if (e.target.closest('.popover-icon')) return;
      e.preventDefault();
      toggleCollapse();
    });
    // close
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'popover-close';
    btn.setAttribute('aria-label', window._popoverText.close);
    btn.textContent = '×';
    btn.addEventListener('click', function(e){
      e.preventDefault(); e.stopPropagation();
      onClose();
    });
    tools.appendChild(btn);
    return tools;
  }
  // Exposed for the info-tip flavor below.
  window._popoverCopyCloneBody = copyCloneBody;
  // Exposed for the command copy button below (= the same clipboard fallback).
  window._popoverLegacyCopy = legacyCopy;
  // Exposed so installInfoTipPinning can reuse the same drag wiring.
  window._popoverAttachDragToBar = attachDragToBar;

  // attachResize: make a pinned clone resizable from any edge / corner.
  // Freezes the current size to px (so edge drags have a base), flips the
  // body to fill-and-scroll via .popover-resizable, and adds 8 drag handles.
  // Idempotent.  Shared by both pin flavors (data-popover + info-tip).
  function attachResize(clone){
    if (!clone || clone._resizeAttached) return;
    clone._resizeAttached = true;
    var r = clone.getBoundingClientRect();
    clone.style.width = r.width + 'px';
    clone.style.height = r.height + 'px';
    clone.classList.add('popover-resizable');
    ['n', 's', 'e', 'w', 'ne', 'nw', 'se', 'sw'].forEach(function(dir){
      var h = document.createElement('div');
      h.className = 'popover-rsz popover-rsz-' + dir;
      h.addEventListener('mousedown', function(e){ startResize(e, clone, dir); });
      clone.appendChild(h);
    });
  }
  function startResize(e, clone, dir){
    e.preventDefault();
    e.stopPropagation();
    var r = clone.getBoundingClientRect();
    var sx = e.clientX, sy = e.clientY;
    var sw = r.width, sh = r.height;
    var sl = r.left + window.scrollX, st = r.top + window.scrollY;
    var MINW = 180, MINH = 90;
    function onMove(ev){
      var dx = ev.clientX - sx, dy = ev.clientY - sy;
      // Viewport bounds in document coordinates (clone is position:absolute).
      // clientWidth/Height exclude the scrollbar so the popover can't be
      // dragged under it.  A 4px margin keeps a sliver visible.
      var M = 4;
      var minLeft = window.scrollX + M;
      var minTop = window.scrollY + M;
      var maxRight = window.scrollX + document.documentElement.clientWidth - M;
      var maxBottom = window.scrollY + document.documentElement.clientHeight - M;
      if (dir.indexOf('e') >= 0){
        clone.style.width = Math.max(MINW, Math.min(sw + dx, maxRight - sl)) + 'px';
      }
      if (dir.indexOf('w') >= 0){
        var w = sw - dx, nl = sl + (sw - w);
        if (nl < minLeft){ w -= (minLeft - nl); }       // clamp left edge to viewport
        w = Math.max(MINW, w);
        clone.style.width = w + 'px';
        clone.style.left = (sl + sw - w) + 'px';
      }
      if (dir.indexOf('s') >= 0){
        clone.style.height = Math.max(MINH, Math.min(sh + dy, maxBottom - st)) + 'px';
      }
      if (dir.indexOf('n') >= 0){
        var h = sh - dy, nt = st + (sh - h);
        if (nt < minTop){ h -= (minTop - nt); }          // clamp top edge to viewport
        h = Math.max(MINH, h);
        clone.style.height = h + 'px';
        clone.style.top = (st + sh - h) + 'px';
      }
    }
    function onUp(){
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
      document.body.style.userSelect = '';
    }
    document.body.style.userSelect = 'none';
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  }
  window._popoverAttachResize = attachResize;

  var clampToViewport = window.popoverClampToViewport;
  // install(primary, opts?): wire a primary element as a popover slot.
  //
  // opts:
  //   noPin: when true, handleClick stops promoting hover popovers into
  //          pinned clones -- the popover stays in its transient hover form
  //          and goes away on mouseleave.  Useful for popovers attached to
  //          buttons / links whose click already has a meaningful action
  //          (= form submit, navigation) so pinning would steal the click.
  //          showHover / hideHover behave the same as the default mode.
  function install(primary, opts){
    opts = opts || {};
    var noPin = !!opts.noPin;
    if (noPin) {
      // Mark the primary so CSS can drop the "click to pin" ::after hint
      // (the hint would lie to the user — clicking won't actually pin).
      primary.classList.add('popover-no-pin');
    }
    var pins = new Map();
    function showAt(p, html, x, y){
      // CONTRACT: html must be trusted server-rendered markup, never a
      // user-derived string -- this is an innerHTML sink (L-C3/L-C4).
      p.innerHTML = html;
      // measure off-screen with visibility:hidden so we can pre-clamp before paint
      p.style.visibility = 'hidden';
      p.style.left = '0px';
      p.style.top  = '0px';
      p.style.display = 'block';
      var rect = p.getBoundingClientRect();
      var pos = clampToViewport(x, y, rect.width, rect.height);
      p.style.left = pos.x + 'px';
      p.style.top  = pos.y + 'px';
      p.style.visibility = '';
    }
    function makeClone(html, x, y, trigger, customTitle){
      var clone = document.createElement('div');
      var dp = primary.getAttribute('data-popover');
      if (dp) clone.setAttribute('data-popover', dp);
      clone.classList.add('is-pinned', 'popover-clone');
      clone.style.position = 'absolute';
      clone.style.visibility = 'hidden';
      // Render at (0,0) to measure, then clamp to viewport.  Pinning adds padding-top
      // for the tools, but we don't want the content's visual position to shift, so
      // we shift up by POPOVER_PIN_TOP_SHIFT_PX after clamping.
      clone.style.left = '0px';
      clone.style.top  = '0px';
      clone.style.display = 'block';
      // body wrapper — CSS target for collapse mode.  Wraps flat text + <br> in a single element.
      var body = document.createElement('div');
      body.className = 'popover-body';
      // CONTRACT: html must be trusted server-rendered markup (innerHTML sink, L-C3/L-C4).
      body.innerHTML = html;
      clone.appendChild(body);
      // Self-unpin callback the global ESC handler invokes for LIFO close.
      // Mirrors what the close-button does so map state stays consistent.
      clone._popoverUnpin = function(){
        clone.remove();
        pins.delete(trigger);
      };
      var titleArg;
      if (customTitle && typeof customTitle === 'object' && customTitle.nodeType) {
        titleArg = customTitle; // pre-rendered node: used verbatim
      } else if (typeof customTitle === 'string' && customTitle) {
        titleArg = capTitle(customTitle);
      } else {
        titleArg = titleFromTrigger(trigger);
      }
      var tools = buildTools(clone, clone._popoverUnpin, titleArg);
      clone.appendChild(tools);
      document.body.appendChild(clone);
      // Bring this clone to the front whenever the user interacts with it,
      // so a stack of pinned popovers behaves like a stack of windows.
      attachRaiseOnFocus(clone);
      // Now that the clone is in the DOM with content + tools, measure + clamp.
      var rect = clone.getBoundingClientRect();
      var pos = clampToViewport(x, y, rect.width, rect.height);
      // Shift up by tools padding so the content lands where the hover popover was.
      clone.style.left = pos.x + 'px';
      clone.style.top  = (pos.y - window.POPOVER_PIN_TOP_SHIFT_PX) + 'px';
      clone.style.visibility = '';
      attachResize(clone);
      return clone;
    }
    // Stuck-popover watchdog.  Browsers do NOT reliably fire mouseout /
    // mouseleave when the cursor moves fast enough to "teleport" out of an
    // element between two frames, so the per-element `mouseleave -> hideHover`
    // wiring in the templates occasionally misses and leaves the hover
    // popover stranded on screen.  CSS `:hover` is the browser's ground truth
    // for "is the pointer over this element" and is immune to dropped events,
    // so we poll it on a rAF-throttled document mousemove: when the hover
    // popover is up but neither its owning trigger nor the popover itself is
    // hovered any more, dismiss it.  Pinned clones are separate elements and
    // are unaffected (= they intentionally persist).
    var hoverTrigger = null;
    var hoverShown = false;
    var hoverHideTimer = null;
    function reconcileHover(){
      if (!hoverShown) return;
      if (hoverTrigger && hoverTrigger.matches && hoverTrigger.matches(':hover')) return;
      if (primary.matches && primary.matches(':hover')) return;
      primary.style.display = 'none';
      hoverShown = false;
      hoverTrigger = null;
    }
    var hoverRaf = false;
    document.addEventListener('mousemove', function(){
      if (!hoverShown || hoverRaf) return;
      hoverRaf = true;
      requestAnimationFrame(function(){ hoverRaf = false; reconcileHover(); });
    }, { passive: true });
    // showHoverAt is the ONE way the primary popover goes on screen in hover
    // form.  It is a named function rather than an inline method because the
    // unpin path needs it too: painting with showAt() alone leaves hoverShown
    // false, and every dismissal route (hideHover's grace timer, the mousemove
    // watchdog) returns early on that flag -- so the popover would be visible
    // and uncloseable.
    function showHoverAt(html, x, y, trigger){
        // A pending grace-hide from the previous trigger must not outlive the
        // new content it would be hiding.
        if (hoverHideTimer){ clearTimeout(hoverHideTimer); hoverHideTimer = null; }
        showAt(primary, html, x, y);
        hoverShown = true;
        if (trigger) {
          hoverTrigger = trigger;
        } else {
          // Derive the owning trigger by hit-testing the anchor point.  Hide
          // the popover's own pointer surface for the test so a popover that
          // got clamped over the anchor doesn't shadow the real trigger.
          var cx = x - window.scrollX, cy = y - window.scrollY;
          var prevPE = primary.style.pointerEvents;
          primary.style.pointerEvents = 'none';
          var under = document.elementFromPoint(cx, cy);
          primary.style.pointerEvents = prevPE;
          hoverTrigger = (under && !primary.contains(under)) ? under : null;
        }
    }
    return {
      showHover: showHoverAt,
      // A grace period, not an immediate hide.  Every wiring calls this from
      // its trigger's mouseleave, and the popover opens 12px BELOW the pointer
      // -- so the natural next gesture, moving into the popover to read or
      // copy the full value, begins by leaving the trigger.  Hiding on that
      // first pixel makes the popover unreachable: it vanishes the moment the
      // reader goes to read it, which on a clipped UA column presents as "the
      // popover sometimes doesn't appear" (still pointer: stays; drifting
      // pointer: gone).
      //
      // 150ms covers the crossing, and at expiry the SAME ground truth
      // reconcileHover already trusts decides the outcome: pointer on the
      // popover or back on its trigger keeps it (re-entering the trigger
      // within the grace therefore no longer blinks), anywhere else hides it.
      // Once the pointer is on the popover, eventual dismissal belongs to the
      // mousemove reconciler, exactly as before.
      hideHover: function(){
        if (hoverHideTimer) clearTimeout(hoverHideTimer);
        hoverHideTimer = setTimeout(function(){
          hoverHideTimer = null;
          reconcileHover();
        }, 150);
      },
      hasPinFor: function(trigger){
        var c = pins.get(trigger);
        if (c && c.isConnected) return true;
        if (c) pins.delete(trigger);
        return false;
      },
      handleClick: function(html, x, y, trigger, customTitle){
        if (noPin) {
          // No-pin mode: keep the popover in hover form so a stray click on
          // an info element doesn't lose the popover, but never promote it
          // into a persistent clone.  Same behaviour as showHover.
          if (html) showAt(primary, html, x, y);
          return;
        }
        var existing = pins.get(trigger);
        if (existing && existing.isConnected){
          // unpin: remove the clone and, assuming we're still over the same trigger, re-show the
          // primary popover in the hover state (= auto-dismisses on mouseleave).  "click again =
          // fully close" makes the pinned -> hover return awkward UX-wise, so we behave as
          // "click again = unpin only".
          existing.remove(); pins.delete(trigger);
          // Back to hover form -- and hover form means the hover STATE, not
          // just the paint.  Handing the trigger over is what lets mouseleave
          // (and the watchdog) close it again.
          if (html) showHoverAt(html, x, y, trigger);
          return;
        }
        if (existing) pins.delete(trigger);
        var clone = makeClone(html, x, y, trigger, customTitle);
        pins.set(trigger, clone);
        // The hover popover is what the clone was made from; hiding it without
        // clearing the flag would leave the two disagreeing about whether a
        // hover popover is on screen.
        primary.style.display = 'none';
        hoverShown = false;
        hoverTrigger = null;
        if (hoverHideTimer){ clearTimeout(hoverHideTimer); hoverHideTimer = null; }
        return clone;
      }
    };
  }
  // ESC closes pinned popovers LIFO: each press peels off the most recently
  // opened clone, so users can incrementally walk back through a stack of
  // pinned helps without nuking the whole working set with one keystroke.
  // Each clone carries a _popoverUnpin callback (set by makeClone /
  // installInfoTipPinning) that also cleans up the install()'s pins Map or
  // the info-tip's pinned class -- the handler just invokes it.
  document.addEventListener('keydown', function(e){
    if (e.key !== 'Escape') return;
    var clones = document.querySelectorAll('.popover-clone');
    if (clones.length === 0){
      // Edge case: a transient .pinned class lingers without a body-level
      // clone (e.g. inline-only popovers).  Clean it so ESC still feels
      // responsive.
      document.querySelectorAll('.info-tip.pinned').forEach(function(t){
        t.classList.remove('pinned');
      });
      return;
    }
    var last = clones[clones.length - 1];
    if (typeof last._popoverUnpin === 'function'){
      last._popoverUnpin();
    } else {
      last.remove();
    }
    // Don't bubble so a higher-level ESC binding (= future modal close,
    // search-bar dismiss, etc.) doesn't also fire on the same press.
    e.preventDefault();
    e.stopPropagation();
  });
  return { install: install };
})();

// shared wrapper that makes info-tip-family elements pinnable (= settings' `?` ball / help
// buttons elsewhere).  Click toggles .info-tip.pinned + extracts the .info-popup into a
// body-level clone and adds drag/collapse tools.  The primary info-popup keeps using its
// existing CSS shown via .info-tip:hover (= the clone is a separate absolute element).
//
// usage: auto-wires .info-tip elements with the data-pinnable attribute.  Designed to coexist
// with pages whose existing hover/click logic already toggles .pinned (e.g. settings.html).
// installInfoTipPinning(root, opts):
//
//   root  -- element subtree whose .info-tip descendants get wired.
//            Default: document.  When opening a <dialog>, pass the dialog
//            element here so newly-rendered tips inside it get wired too.
//
//   opts  -- optional behaviour overrides:
//     container  : DOM node the pin clone is appended to.
//                  Default: document.body.
//                  For tips inside a <dialog>, pass the dialog so the clone
//                  inherits the dialog's top-layer (= renders above the
//                  ::backdrop overlay).
//     positionMode : 'absolute' (default) -- coords are page-relative
//                                            (= include scrollX/Y).  Used
//                                            for body-level clones so they
//                                            stay anchored as the page scrolls.
//                    'fixed' -- coords are viewport-relative (no scroll).
//                               Required for clones inside a <dialog>
//                               because the dialog's top-layer ignores
//                               document scroll.
//     dragClampMargin : minimum pixels of the clone (title bar) that must
//                       remain inside the viewport when the operator drags
//                       it.  Default 24px so the bar is always grabbable.
//
// Multi-pin: each .info-tip stores its current clone on `tip._pinClone`,
// so different tips can be pinned simultaneously and ESC peels them in
// LIFO order via the global ESC handler.  Re-clicking the same tip
// removes its clone.
window.installInfoTipPinning = window.installInfoTipPinning || function(root, opts){
  root = root || document;
  opts = opts || {};
  var container = opts.container || document.body;
  var positionMode = opts.positionMode === 'fixed' ? 'fixed' : 'absolute';
  var dragClampMargin = typeof opts.dragClampMargin === 'number' ? opts.dragClampMargin : 24;

  // Drag handler that matches the chosen position mode.  The factory
  // captures positionMode in its closure so each pinned clone keeps the
  // coord space it was created in even after popoverPin's globals get
  // re-installed.
  function attachDrag(bar, clone){
    bar.addEventListener('mousedown', function(e){
      if (e.target.closest('button')) return;
      e.preventDefault();
      var rect = clone.getBoundingClientRect();
      var sx = e.clientX, sy = e.clientY;
      // position:absolute keeps the popup attached to the document, so
      // mouse moves accumulate from a page-relative origin (= rect + scroll).
      // position:fixed pins to the viewport; origin is the raw rect.
      var ox = rect.left + (positionMode === 'absolute' ? window.scrollX : 0);
      var oy = rect.top  + (positionMode === 'absolute' ? window.scrollY : 0);
      function clampX(x){
        var vw = document.documentElement.clientWidth;
        var w  = clone.offsetWidth;
        var keep = dragClampMargin;
        // Express bounds in the same coord space as `x` (= page-relative
        // when absolute, viewport-relative when fixed).  scrollX is 0 for
        // the fixed branch since we never added it above.
        var base = positionMode === 'absolute' ? window.scrollX : 0;
        var minX = base + keep - w;
        var maxX = base + vw - keep;
        if (x < minX) x = minX;
        if (x > maxX) x = maxX;
        return x;
      }
      function clampY(y){
        var vh = document.documentElement.clientHeight;
        var keep = dragClampMargin;
        var base = positionMode === 'absolute' ? window.scrollY : 0;
        var minY = base;
        var maxY = base + vh - keep;
        if (y < minY) y = minY;
        if (y > maxY) y = maxY;
        return y;
      }
      function onMove(ev){
        clone.style.left = clampX(ox + ev.clientX - sx) + 'px';
        clone.style.top  = clampY(oy + ev.clientY - sy) + 'px';
      }
      function onUp(){
        document.removeEventListener('mousemove', onMove);
        document.removeEventListener('mouseup', onUp);
      }
      document.addEventListener('mousemove', onMove);
      document.addEventListener('mouseup', onUp);
    });
  }

  var tips = root.querySelectorAll('.info-tip');
  tips.forEach(function(tip){
    // Tips inside a <dialog> need dialog-aware wiring (= container + fixed
    // positioning).  When skipInDialog is set (the default for the page-load
    // auto-wire), leave them for the dialog's own setup to handle so we
    // don't bind a body-targeted listener that would race the dialog one.
    if (opts.skipInDialog && tip.closest && tip.closest('dialog')) return;
    if (tip.dataset.pinWired === '1') return;
    tip.dataset.pinWired = '1';
    tip.addEventListener('click', function(e){
      // let clicks on links / child elements inside the popup through.  Only the tip ball itself toggles the pin.
      if (e.target !== tip && !e.target.classList.contains('info-popup')) {
        if (e.target.closest('.info-popup')) return;
      }
      e.preventDefault(); e.stopPropagation();
      var existing = tip._pinClone;
      if (existing && existing.isConnected){
        existing.remove(); tip._pinClone = null;
        tip.classList.remove('pinned');
        // blur the tip.  Without this, :focus CSS re-shows the inline popup,
        // which reads as "click doesn't dismiss it" (= fixes a user-reported bug).
        if (typeof tip.blur === 'function') tip.blur();
        return;
      }
      var popup = tip.querySelector('.info-popup');
      if (!popup) return;
      // Safety net: clear any transient hover-portal clones in our container
      // before we paint the pin clone.  Without this, callers that build
      // their own hover portal (= bans.html dialog) can briefly show the
      // hover clone stacked behind the pin clone if the click event arrives
      // before the caller's own dismiss handler.
      try {
        container.querySelectorAll('.info-popup-portal').forEach(function(n){ n.remove(); });
      } catch (_){}
      var rect = tip.getBoundingClientRect();
      // Initial coords land in the chosen space; popoverClampToViewport
      // below will reposition them after measurement.
      var x = rect.left + (positionMode === 'absolute' ? window.scrollX : 0);
      var y = rect.bottom + (positionMode === 'absolute' ? window.scrollY : 0) + 4 - window.POPOVER_PIN_TOP_SHIFT_PX;

      var clone = document.createElement('div');
      clone.classList.add('info-popup', 'info-popup-pinned', 'popover-clone', 'is-pinned');
      clone.setAttribute('data-popover', 'info');
      clone.style.position = positionMode;
      clone.style.left = x + 'px';
      clone.style.top  = y + 'px';
      clone.style.display = 'block';
      var body = document.createElement('div');
      body.className = 'popover-body';
      // Clone the server-rendered popup content node-for-node instead of
      // round-tripping through innerHTML: node cloning never re-parses a
      // string, so a future template change can't turn this into an
      // HTML-injection sink (L-C3/L-C4: popover content is trusted server
      // markup only).
      for (var cn = popup.firstChild; cn; cn = cn.nextSibling) {
        body.appendChild(cn.cloneNode(true));
      }
      clone.appendChild(body);
      // tools = Windows-style title bar (= full-width strip, drag region on
      // the bar itself, collapse + close at the right).  Mirrors the bar
      // built by popoverPin.buildTools so behavior and styling stay shared.
      var tools = (function(){
        var t = document.createElement('div');
        t.className = 'popover-tools';
        attachDrag(t, clone);
        var icon = document.createElement('span');
        icon.className = 'popover-icon';
        icon.setAttribute('aria-label', window._popoverText.icon);
        icon.setAttribute('role', 'button');
        icon.setAttribute('tabindex', '0');
        icon.textContent = 'ⓘ';
        // Windows-style "double-click the app icon to close".  Use
        // stopImmediatePropagation so the title bar's dblclick-to-collapse
        // handler never runs in any browser (some browsers process bubble
        // listeners before target listeners finish their stopPropagation
        // chain).  The title bar handler also bails when e.target is the
        // icon -- belt-and-braces, see below.
        icon.addEventListener('dblclick', function(e){
          e.preventDefault();
          e.stopImmediatePropagation();
          if (typeof clone._popoverUnpin === 'function') clone._popoverUnpin();
        });
        t.appendChild(icon);
        // Title: the tip's own (data-pin-title) where it sits in no labelling
        // context -- the reload notice bar's help -- else from the nearest
        // one, same precedence as the popoverPin flavor so stacked pins
        // behave identically.
        var titleText = tip.getAttribute('data-pin-title') || '';
        if (!titleText){
          var anchor = tip.closest && tip.closest(window._popoverTitleAnchors ||
            'h1,h2,h3,h4,h5,h6, legend, th, label, .label, .field-label, .field, .bcd-card');
          if (anchor && typeof window._popoverExtractVisibleText === 'function'){
            titleText = window._popoverExtractVisibleText(anchor);
          }
        }
        if (typeof window._popoverCapTitle === 'function'){
          titleText = window._popoverCapTitle(titleText);
        }
        if (titleText){
          var ti = document.createElement('span');
          ti.className = 'popover-title';
          ti.textContent = titleText;
          t.appendChild(ti);
        }
        function btn(cls, label, _unused_title, text, handler){
          var b = document.createElement('button');
          b.type = 'button'; b.className = cls;
          b.setAttribute('aria-label', label); b.textContent = text;
          b.addEventListener('click', handler);
          return b;
        }
        // copy-to-clipboard (= shares the helper from popoverPin so behavior /
        // visual feedback match across both pinning flavors).
        var cp = btn('popover-copy', window._popoverText.copy, 'copy contents to clipboard', '❐', function(e){
          e.preventDefault(); e.stopPropagation();
          if (typeof window._popoverCopyCloneBody === 'function'){
            window._popoverCopyCloneBody(clone, cp);
          }
        });
        t.appendChild(cp);
        // collapse.  Title-bar double-click below shares the toggle so the
        // glyph stays in sync whichever path fired it.  Width is frozen on
        // collapse so the bar keeps its current horizontal footprint -- same
        // pattern as the popoverPin flavor.
        function toggleCollapse(){
          // Mirror the popoverPin toggleCollapse: keep the frozen width on
          // expand so collapse-and-restore preserves the horizontal footprint
          // (manual resize or initial render).  Also clear inline height so
          // the !important collapse rule applies (= Chromium lets a regular
          // inline declaration beat !important author rules here).
          var willCollapse = !clone.classList.contains('popover-collapsed');
          if (willCollapse){
            clone.style.width = clone.getBoundingClientRect().width + 'px';
            clone._popoverPrevHeight = clone.style.height;
            clone.style.height = '';
          } else {
            clone.style.height = clone._popoverPrevHeight || '';
            clone._popoverPrevHeight = null;
          }
          var on = clone.classList.toggle('popover-collapsed');
          col.textContent = on ? '▸' : '▾';
        }
        var col = btn('popover-collapse', window._popoverText.collapse,
          'toggle one-line / full (double-click title bar also works)',
          '▾',
          function(e){ e.preventDefault(); e.stopPropagation(); toggleCollapse(); }
        );
        t.appendChild(col);
        t.addEventListener('dblclick', function(e){
          if (e.target.closest('button')) return;
          // double-guard: ignore dblclicks originating on the icon -- those
          // are handled separately as the "double-click the app icon to
          // close" gesture and must not also collapse the popover.
          if (e.target.closest('.popover-icon')) return;
          e.preventDefault();
          toggleCollapse();
        });
        // close.  Defer to the shared _popoverUnpin callback so click and ESC
        // run the same teardown (= clone DOM remove + tip state reset).
        var cl = btn('popover-close', window._popoverText.close, 'close', '×', function(e){
          e.preventDefault(); e.stopPropagation();
          if (typeof clone._popoverUnpin === 'function') clone._popoverUnpin();
        });
        t.appendChild(cl);
        return t;
      })();
      // ESC handler in popoverPin invokes this to peel pinned info-tip clones
      // off in LIFO order.  Mirrors the close-button logic.
      clone._popoverUnpin = function(){
        clone.remove();
        tip._pinClone = null;
        tip.classList.remove('pinned');
        if (typeof tip.blur === 'function') tip.blur();
      };
      clone.appendChild(tools);
      // Append to the configured container.  For dialogs, this puts the
      // clone inside the dialog's top-layer so it renders above the backdrop.
      container.appendChild(clone);
      if (typeof window._popoverAttachRaiseOnFocus === 'function'){
        window._popoverAttachRaiseOnFocus(clone);
      }
      // Edge-aware reposition.  In absolute mode the clamp helper works in
      // page coords (= adds scroll internally).  In fixed mode we clamp
      // inline against viewport coords (no scroll).
      if (positionMode === 'absolute' && window.popoverClampToViewport) {
        var clrect = clone.getBoundingClientRect();
        var pos = window.popoverClampToViewport(
          rect.left + window.scrollX - 12,   // popoverClampToViewport adds +12 internally
          rect.bottom + window.scrollY + 4 - 12,
          clrect.width, clrect.height);
        clone.style.left = pos.x + 'px';
        clone.style.top  = (pos.y - window.POPOVER_PIN_TOP_SHIFT_PX) + 'px';
      } else if (positionMode === 'fixed') {
        var fr = clone.getBoundingClientRect();
        var vw = document.documentElement.clientWidth;
        var vh = document.documentElement.clientHeight;
        var pad = 8;
        var fx = rect.left;
        if (fx + fr.width + pad > vw) fx = vw - fr.width - pad;
        if (fx < pad) fx = pad;
        var fy = rect.bottom + 4 - window.POPOVER_PIN_TOP_SHIFT_PX;
        if (fy + fr.height + pad > vh) fy = rect.top - fr.height - 4;
        if (fy < pad) fy = pad;
        clone.style.left = fx + 'px';
        clone.style.top  = fy + 'px';
      }
      if (typeof window._popoverAttachResize === 'function') window._popoverAttachResize(clone);
      tip._pinClone = clone;
      tip.classList.add('pinned');
    });
  });
};

// Edge-aware positioning for the inline hover .info-popup.  Without this,
// tips near the right or bottom of the viewport show their popups clipped
// (= cut off) or pushed off-screen.  We listen on the capture phase so the
// flip classes land before the :hover style transition is painted.
//
//   .info-popup-flip-x : popup would overflow right → anchor on the right edge instead
//   .info-popup-flip-y : popup would overflow bottom → anchor above the tip instead
//
// Measurement happens with visibility:hidden + display:block to avoid a flash;
// classes are reset on mouseleave / focusout so the same tip can re-evaluate
// on the next interaction (= viewport / page scroll may have moved it).
window.installInfoPopupEdgeFlip = window.installInfoPopupEdgeFlip || function(){
  function position(tip){
    var popup = tip.querySelector(':scope > .info-popup');
    if (!popup) return;
    popup.classList.remove('info-popup-flip-x', 'info-popup-flip-y');
    // measure without showing
    var prevVis = popup.style.visibility;
    var prevDis = popup.style.display;
    popup.style.visibility = 'hidden';
    popup.style.display = 'block';
    var tipR = tip.getBoundingClientRect();
    var popR = popup.getBoundingClientRect();
    var vw = document.documentElement.clientWidth;
    var vh = document.documentElement.clientHeight;
    // horizontal: popup anchored at tip.left.  Overflow if right edge spills past vw.
    if (tipR.left + popR.width > vw - 8) {
      popup.classList.add('info-popup-flip-x');
    }
    // vertical: popup anchored at tip.bottom + 30% of tip height.  Overflow if popup
    // bottom spills past vh.
    var popTop = tipR.bottom + tipR.height * 0.3;
    if (popTop + popR.height > vh - 8) {
      popup.classList.add('info-popup-flip-y');
    }
    popup.style.visibility = prevVis;
    popup.style.display = prevDis;
  }
  // capture so the class lands before :hover paint.  Also fires for
  // .src-badge-tip (a source badge that shows its own .info-popup on hover/focus,
  // e.g. the dashboard's "from access log" source badge) -- position() is generic (it
  // reads the element's own > .info-popup), so the same edge-flip applies.
  document.addEventListener('mouseenter', function(e){
    var t = e.target;
    if (t && t.nodeType === 1 && t.classList &&
        (t.classList.contains('info-tip') || t.classList.contains('src-badge-tip'))) position(t);
  }, true);
  document.addEventListener('focusin', function(e){
    var t = e.target;
    if (t && t.closest) {
      var tip = t.closest('.info-tip, .src-badge-tip');
      if (tip) position(tip);
    }
  });
};

// Command copy: a ❐ beside each <code class="cmd">, the one-line shell command
// a page tells the operator to run -- `sudo nginx -t && sudo nginx -s reload`
// in the settings' saved banner and footer, the hunt page's rule dialogs, the
// overview's upgrade review and the reload notice's help.  A click puts the
// command alone on the clipboard and turns the glyph into a green ✓ for a
// moment, as the pinned popover's copy button does.  The button is added here
// rather than written into the i18n strings, so a page without this script
// shows the plain command and no dead button.
//
// installCommandCopy(root) wires the <code class="cmd"> under root.  The
// page-load auto-wire below covers the server-rendered ones, and a
// MutationObserver on <body> covers markup that arrives later -- the help
// popovers the settings page fills from <script type="text/html"> blocks,
// the ask page's rule modal, a pinned popover's clone -- so a page needs no
// call of its own.  The click is one delegated listener on the document, so
// a button that travelled into a clone (cloneNode carries no listeners)
// works the same.
// The label's words, in the page's language: the partial that loads this
// script puts them on its <script> tag (data-txt-copy / data-txt-copied), so
// the strings stay in the server's dictionary.  document.currentScript is
// that tag while a classic script runs at parse time.
window._cmdCopyText = window._cmdCopyText || (function(){
  var s = document.currentScript, d = (s && s.dataset) || {};
  return { copy: d.txtCopy || 'Copy this command', copied: d.txtCopied || 'Copied' };
})();
window.installCommandCopy = window.installCommandCopy || function(root){
  root = root || document;
  if (!root.querySelectorAll) return;
  function wire(code){
    for (var i = 0; i < code.children.length; i++){
      if (code.children[i].classList.contains('cmd-copy')) return;
    }
    var t = window._cmdCopyText;
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'cmd-copy';
    b.setAttribute('aria-label', t.copy);
    var g = document.createElement('span'); g.className = 'cmd-copy-glyph'; g.textContent = '❐';
    var p = document.createElement('span'); p.className = 'cmd-copy-pop'; p.textContent = t.copy;
    b.appendChild(g); b.appendChild(p);
    // Inside the <code>, at its end: the command and its button are one
    // chip (the box encloses both, and a wrapped command keeps the button
    // on its last word).  The click reads the code's text around the button.
    code.appendChild(b);
  }
  // The root itself too: a MutationObserver hands over each added node, and
  // a <code class="cmd"> written straight into a help text is such a node
  // (querySelectorAll looks at descendants only).
  if (root.matches && root.matches('code.cmd')) wire(root);
  root.querySelectorAll('code.cmd').forEach(wire);
};
document.addEventListener('click', function(e){
  var btn = e.target && e.target.closest ? e.target.closest('button.cmd-copy') : null;
  if (!btn) return;
  e.preventDefault();
  var code = btn.parentNode;
  if (!code || !code.classList || !code.classList.contains('cmd')) return;
  // The command alone: the button's glyph and label are children too.
  var text = '';
  for (var n = code.firstChild; n; n = n.nextSibling){
    if (n.nodeType === 3) text += n.nodeValue;
    else if (n.nodeType === 1 && !(n.classList && n.classList.contains('cmd-copy'))) text += n.textContent;
  }
  text = text.trim();
  if (!text) return;
  function ok(){
    var t = window._cmdCopyText, g = btn.querySelector('.cmd-copy-glyph'), p = btn.querySelector('.cmd-copy-pop');
    if (btn._cmdCopyTimer) clearTimeout(btn._cmdCopyTimer);
    if (g) g.textContent = '✓';
    if (p) p.textContent = t.copied;
    btn.classList.add('is-ok');
    btn._cmdCopyTimer = setTimeout(function(){
      if (g) g.textContent = '❐';
      if (p) p.textContent = t.copy;
      btn.classList.remove('is-ok');
      btn._cmdCopyTimer = null;
    }, 900);
  }
  function legacy(){
    if (typeof window._popoverLegacyCopy === 'function') window._popoverLegacyCopy(text, ok);
  }
  if (navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(ok, legacy);
    return;
  }
  legacy();
});

// auto-wire on DOMContentLoaded (= any page with an info-tip becomes pinnable automatically,
// and every <code class="cmd"> gets its copy button).
document.addEventListener('DOMContentLoaded', function(){
  if (window.installCommandCopy){
    window.installCommandCopy(document);
    if (window.MutationObserver && document.body){
      new MutationObserver(function(records){
        records.forEach(function(r){
          r.addedNodes.forEach(function(n){
            if (n.nodeType === 1) window.installCommandCopy(n);
          });
        });
      }).observe(document.body, { childList: true, subtree: true });
    }
  }
  if (window.installInfoTipPinning) window.installInfoTipPinning(document, { skipInDialog: true });
  if (window.installInfoPopupEdgeFlip) window.installInfoPopupEdgeFlip();
});
