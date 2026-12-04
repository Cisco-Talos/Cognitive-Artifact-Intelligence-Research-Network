# Copyright (c) 2026 Cisco Systems, Inc. and its affiliates
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# SPDX-License-Identifier: MIT

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CAIRN Explorer</title>
<link rel="icon" type="image/png" href="/favicon.png">
<script src="https://cdn.jsdelivr.net/npm/chart.js@4/dist/chart.umd.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chartjs-chart-treemap@2/dist/chartjs-chart-treemap.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chartjs-adapter-date-fns@3/dist/chartjs-adapter-date-fns.bundle.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chartjs-plugin-datalabels@2/dist/chartjs-plugin-datalabels.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/hammerjs@2/hammer.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chartjs-plugin-zoom@2/dist/chartjs-plugin-zoom.min.js"></script>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  :root {
    --bg:        #0d0f14;
    --surface:   #13161e;
    --surface2:  #1a1e28;
    --border:    #252a38;
    --text:      #c8ccd8;
    --text-dim:  #5a6070;
    --accent:    #4f8ef7;
    --accent2:   #7c5aef;
    --danger:    #ef5a5a;
    --success:   #4fef8e;
    --warn:      #efb84f;

    --c-sample:   #4f8ef7;
    --c-rule:     #7c5aef;
    --c-filter:   #4fef8e;
    --c-provider: #efb84f;
    --c-imphash:  #ef8e4f;
    --c-domain:   #ef5a9a;
    --c-cert:     #c084fc;
    --c-submitter:#38bdf8;
  }

  html, body { height: 100%; background: var(--bg); color: var(--text); font-family: 'JetBrains Mono', 'Fira Code', monospace; font-size: 13px; }

  #layout { display: flex; height: 100vh; overflow: hidden; }

  /* ── Sidebar ── */
  #sidebar {
    width: 340px; min-width: 280px; max-width: 420px;
    background: var(--surface);
    border-right: 1px solid var(--border);
    display: flex; flex-direction: column;
    overflow: hidden;
    transition: width .25s cubic-bezier(.4,0,.2,1),
                min-width .25s cubic-bezier(.4,0,.2,1);
  }
  #layout.sidebar-hidden #sidebar { width: 0; min-width: 0; }

  /* ── "HIDE PANEL" button inside the sidebar controls ── */
  #btn-sidebar-hide {
    width: 100%; padding: 5px 8px; border-radius: 4px; cursor: pointer;
    font-family: inherit; font-size: 11px; letter-spacing: .06em;
    border: 1px solid var(--border); background: var(--surface2); color: var(--text-dim);
    transition: border-color .15s, color .15s;
    text-align: center;
  }
  #btn-sidebar-hide:hover { border-color: var(--accent); color: var(--text); }

  /* ── Re-expand tab — only shown when sidebar is collapsed ── */
  #btn-collapse {
    display: none;
    position: absolute; left: 0; top: 50%; transform: translateY(-50%);
    z-index: 15;
    padding: 14px 6px;
    border: 1px solid var(--accent); border-left: none;
    border-radius: 0 5px 5px 0;
    background: rgba(19,22,30,.92); backdrop-filter: blur(4px);
    color: var(--accent); cursor: pointer;
    font-size: 11px; line-height: 1;
    transition: background .15s;
    user-select: none;
  }
  #btn-collapse:hover { background: rgba(79,142,247,.15); }
  #layout.sidebar-hidden #btn-collapse { display: block; }

  /* ── Orb stack — upper-right of sidebar header ── */
  #orb-stack {
    position: absolute; top: 8px; right: 8px; z-index: 3;
    display: flex; flex-direction: column; align-items: center; gap: 6px;
  }
  .orb-wrap { position: relative; cursor: pointer; }
  .orb-btn {
    width: 32px; height: 32px; padding: 0; border: none; border-radius: 50%;
    background: rgba(19,22,30,.9);
    box-shadow: 0 0 10px rgba(79,142,247,.15), inset 0 0 6px rgba(79,142,247,.08);
    cursor: pointer; position: relative; z-index: 2;
    transition: all .3s;
    display: flex; align-items: center; justify-content: center;
  }
  .orb-btn canvas { width: 22px; height: 22px; }
  .orb-btn:hover { box-shadow: 0 0 16px rgba(79,142,247,.35), inset 0 0 8px rgba(79,142,247,.15); }
  .orb-btn.active {
    box-shadow: 0 0 20px rgba(79,142,247,.5), 0 0 40px rgba(79,142,247,.15), inset 0 0 8px rgba(79,142,247,.2);
  }
  .orb-glow {
    position: absolute; inset: -6px; border-radius: 50%; z-index: 1;
    background: radial-gradient(circle, rgba(79,142,247,.12) 0%, transparent 70%);
    pointer-events: none; transition: opacity .3s; opacity: 0.5;
  }
  .orb-btn.active + .orb-glow { opacity: 1; }

  /* Orbit orb — amber accent */
  #btn-demo {
    box-shadow: 0 0 10px rgba(247,182,79,.15), inset 0 0 6px rgba(247,182,79,.08);
  }
  #btn-demo:hover { box-shadow: 0 0 16px rgba(247,182,79,.35), inset 0 0 8px rgba(247,182,79,.15); }
  #btn-demo.active {
    box-shadow: 0 0 20px rgba(247,182,79,.5), 0 0 40px rgba(247,182,79,.15), inset 0 0 8px rgba(247,182,79,.2);
  }
  #demo-orb-glow {
    background: radial-gradient(circle, rgba(247,182,79,.12) 0%, transparent 70%);
  }
  /* Table orb — muted teal accent */
  #btn-table.orb-btn {
    box-shadow: 0 0 6px rgba(79,247,182,.08), inset 0 0 4px rgba(79,247,182,.04);
  }
  #btn-table.orb-btn:hover { box-shadow: 0 0 10px rgba(79,247,182,.18), inset 0 0 6px rgba(79,247,182,.08); }
  #btn-table.orb-btn.active {
    box-shadow: 0 0 14px rgba(79,247,182,.3), 0 0 28px rgba(79,247,182,.08), inset 0 0 6px rgba(79,247,182,.12);
  }
  #table-orb-glow {
    background: radial-gradient(circle, rgba(79,247,182,.06) 0%, transparent 70%);
  }

  /* Orbit mode — logo watermark over graph */
  #demo-logo {
    display: none; position: absolute; top: 24px; left: 24px; z-index: 6;
    opacity: 0.25; pointer-events: none;
    width: 220px; height: auto;
    filter: grayscale(0.3);
  }
  #layout.sidebar-hidden #demo-logo.visible { display: block; }

  /* ── Analytics chart cards ── */
  .scale-toggle {
    font-family: inherit; font-size: 9px; letter-spacing: .06em;
    padding: 2px 6px; border-radius: 3px; cursor: pointer;
    background: var(--surface2); border: 1px solid var(--border); color: var(--text-dim);
    transition: all .15s;
  }
  .scale-toggle:hover { border-color: var(--accent); color: var(--text); }
  .scale-toggle.active { border-color: var(--accent); color: var(--accent); background: rgba(79,142,247,.1); }
  .filter-badge {
    display: none; font-size: 9px; color: var(--accent); cursor: pointer;
    padding: 2px 6px; border: 1px solid var(--accent); border-radius: 3px;
    margin-left: auto;
  }
  .filter-badge.visible { display: inline-block; }

  #sidebar-header {
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
    display: flex; flex-direction: column; align-items: center; gap: 10px;
    position: relative;
  }

  #sidebar-header img {
    height: auto; object-fit: contain; display: block;
  }

  #stats { display: flex; gap: 12px; margin-top: 0; justify-content: center; }
  .stat { text-align: center; }
  .stat .n { font-size: 16px; color: var(--text); }
  .stat .l { font-size: 10px; color: var(--text-dim); letter-spacing: .08em; }

  /* ── Controls ── */
  #controls {
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
    display: flex; flex-direction: column; gap: 7px;
  }

  #search {
    background: var(--surface2); border: 1px solid var(--border);
    color: var(--text); padding: 6px 10px; border-radius: 4px;
    width: 100%; outline: none; font-family: inherit; font-size: 12px;
  }
  #search:focus { border-color: var(--accent); }

  .toggle-row { display: flex; flex-wrap: wrap; gap: 5px; }

  .tog {
    padding: 3px 9px; border-radius: 3px; cursor: pointer;
    font-size: 10px; letter-spacing: .06em; border: 1px solid transparent;
    transition: opacity .15s;
  }
  .tog.active { opacity: 1; }
  .tog.inactive { opacity: .35; }
  .tog-sample   { background: var(--c-sample);   color: #000; }
  .tog-rule     { background: var(--c-rule);     color: #fff; }
  .tog-filter   { background: var(--c-filter);   color: #000; }
  .tog-provider { background: var(--c-provider); color: #000; }
  .tog-imphash  { background: var(--c-imphash);  color: #000; }
  .tog-domain   { background: var(--c-domain);   color: #fff; }
  .tog-cert      { background: var(--c-cert);      color: #000; }
  .tog-submitter { background: var(--c-submitter); color: #000; }

  .btn-row { display: flex; gap: 6px; }
  .btn {
    flex: 1; padding: 5px 8px; border-radius: 4px; cursor: pointer;
    font-family: inherit; font-size: 11px; letter-spacing: .06em;
    border: 1px solid var(--border); background: var(--surface2); color: var(--text);
    transition: border-color .15s, background .15s;
  }
  .btn:hover { border-color: var(--accent); background: var(--surface); }
  .btn.active { border-color: var(--accent); color: var(--accent); }
  .btn.primary { background: var(--accent); color: #000; border-color: var(--accent); }
  .btn.primary:hover { background: #6aa3ff; }
  #btn-clear-filters {
    background: #202631; border-color: #333c4d; color: #aeb7c8;
  }
  #btn-clear-filters:hover { background: #272f3d; border-color: #47546a; color: var(--text); }

  /* ── Graph legend ── */
  #graph-legend {
    position: absolute; bottom: 12px; left: 12px; z-index: 10;
    max-width: 232px; padding: 6px 8px; border: 1px solid var(--border); border-radius: 4px;
    background: rgba(13,15,20,.82); color: var(--text-dim); font-size: 10px;
    backdrop-filter: blur(4px);
  }
  #graph-legend summary { cursor: pointer; color: var(--text); letter-spacing: .06em; }
  #graph-legend[open] summary { margin-bottom: 6px; }
  .legend-grid { display: grid; grid-template-columns: repeat(2, max-content); gap: 4px 10px; }
  .legend-item { display: flex; align-items: center; gap: 5px; }
  .legend-dot { width: 7px; height: 7px; border-radius: 50%; flex: 0 0 auto; }

  /* ── Editor sections (rules / filters / providers) ── */
  .editor-section {
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }
  .editor-section-header {
    padding: 9px 16px;
    font-size: 10px; letter-spacing: .12em; color: var(--text-dim);
    cursor: pointer; user-select: none;
    display: flex; justify-content: space-between; align-items: center;
  }
  .editor-section-header:hover { color: var(--text); }
  .chevron { font-size: 10px; transition: transform .2s; }
  .chevron.open { transform: rotate(90deg); }
  .editor-section-body {
    overflow-y: auto; max-height: 200px;
    padding: 4px 0;
  }

  .rule-tier-header {
    padding: 6px 16px 3px; font-size: 10px; letter-spacing: .08em;
    color: var(--accent); font-weight: 600; border-bottom: 1px solid var(--border);
    margin-top: 4px;
  }
  .rule-tier-header:first-child { margin-top: 0; }
  .rule-item, .filter-item, .provider-item {
    padding: 4px 16px; cursor: pointer; font-size: 11px;
    display: flex; align-items: center; gap: 7px;
    white-space: nowrap; overflow: hidden;
    border-left: 2px solid transparent;
  }
  .rule-item:hover, .filter-item:hover, .provider-item:hover { background: var(--surface2); }
  .rule-item.rule-active  { background: var(--surface2); border-left-color: var(--accent); }
  .provider-item.prov-active { background: var(--surface2); border-left-color: var(--warn); }
  .rule-item span.rname, .filter-item span.fname, .provider-item span.pname {
    overflow: hidden; text-overflow: ellipsis; color: var(--text); flex: 1; min-width: 0;
  }
  .enabled-dot { width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0; }
  .enabled-dot.on  { background: var(--success); }
  .enabled-dot.off { background: var(--text-dim); }

  /* Hit count badge */
  .hit-badge {
    flex-shrink: 0; font-size: 10px; padding: 1px 6px;
    border-radius: 8px; background: var(--surface2); color: var(--text-dim);
    border: 1px solid var(--border);
  }
  .hit-badge.zero { opacity: .3; }
  .hit-badge.t3   { border-color: var(--accent); color: var(--accent); }
  .hit-badge.prov { border-color: var(--warn); color: var(--warn); }

  /* ── Floating detail panel (over graph) ── */
  #detail-panel {
    display: flex; position: absolute;
    top: 50%; left: 12px;
    max-height: calc(100% - 240px);
    width: 340px; max-width: calc(100% - 24px);
    background: rgba(19,22,30,.88); border: 1px solid var(--border);
    border-radius: 6px; z-index: 11;
    flex-direction: column; overflow: hidden;
    backdrop-filter: blur(8px);
    box-shadow: 0 4px 24px rgba(0,0,0,.5);
    transform: translateY(-50%) translateX(-110%);
    transition: transform .25s cubic-bezier(.4,0,.2,1);
  }
  #detail-panel.open { transform: translateY(-50%) translateX(0); }

  #detail-header {
    padding: 8px 12px; border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between;
    flex-shrink: 0;
  }
  #detail-title { font-size: 11px; color: var(--accent); letter-spacing: .1em; text-transform: uppercase; }
  #detail-close {
    background: none; border: none; color: var(--text-dim);
    cursor: pointer; font-size: 14px; padding: 2px 6px; line-height: 1;
  }
  #detail-close:hover { color: var(--text); }

  #detail {
    flex: 1; overflow-y: auto; padding: 14px 16px;
    min-height: 0;
  }

  .detail-section { margin-bottom: 14px; }
  .detail-section h3 {
    font-size: 10px; letter-spacing: .12em; color: var(--text-dim);
    text-transform: uppercase; margin-bottom: 6px;
    border-bottom: 1px solid var(--border); padding-bottom: 4px;
  }
  details.detail-section summary {
    font-size: 10px; letter-spacing: .12em; color: var(--text-dim);
    text-transform: uppercase; margin-bottom: 6px; cursor: pointer;
    border-bottom: 1px solid var(--border); padding-bottom: 4px; list-style: none;
  }
  details.detail-section summary::before { content: '▸ '; }
  details.detail-section[open] summary::before { content: '▾ '; }

  .kv-grid { display: grid; grid-template-columns: max-content 1fr; gap: 2px 12px; }
  .kv-k { color: var(--text-dim); font-size: 11px; }
  .kv-v { color: var(--text); font-size: 11px; word-break: break-all; }

  .tag {
    display: inline-block; margin: 2px 3px 2px 0;
    padding: 1px 7px; border-radius: 3px; font-size: 10px;
    background: var(--surface2); color: var(--text-dim); border: 1px solid var(--border);
  }

  .pill {
    display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 10px; margin: 1px;
  }
  .pill-t1 { background: #2a2f3e; color: #8a9ab8; border: 1px solid #3a4060; }
  .pill-t2 { background: #2d2040; color: #9a7aef; border: 1px solid #4a3070; }
  .pill-t3 { background: #1a2040; color: var(--accent); border: 1px solid #2a4080; }

  .family-badge {
    display: inline-block; padding: 2px 10px; border-radius: 3px;
    font-size: 12px; letter-spacing: .08em; font-weight: bold;
    background: var(--accent); color: #000;
  }

  .url-list { font-size: 10px; line-height: 1.8; word-break: break-all; color: var(--text-dim); }

  .det-count { font-size: 22px; }
  .det-high { color: var(--danger); }
  .det-med  { color: var(--warn); }
  .det-low  { color: var(--success); }

  .raw-json-pre {
    background: var(--bg); border: 1px solid var(--border); border-radius: 4px;
    padding: 8px; font-size: 10px; max-height: 240px; overflow-y: auto;
    white-space: pre; word-break: break-all; margin-top: 6px;
  }

  /* ── Graph canvas ── */
  #graph-wrap {
    flex: 1; position: relative; overflow: hidden;
    background: radial-gradient(ellipse at 60% 40%, #111420 0%, #0d0f14 70%);
    --report-width: min(480px, 50vw);
    --detail-width: 340px;
    --overlay-gutter: 12px;
    --toolbar-clearance: var(--overlay-gutter);
    container-type: inline-size;
  }

  #graph-canvas { width: 100%; height: 100%; display: block; }
  #graph-3d { position: absolute; inset: 0; display: none; }
  #graph-3d canvas { display: block; }

  /* ── Family filter pills (graph overlay top-left) ── */
  #family-pills {
    position: absolute; top: 10px; left: var(--overlay-gutter);
    right: max(var(--overlay-gutter), var(--toolbar-clearance)); z-index: 10;
    display: flex; flex-wrap: wrap; gap: 4px; align-content: flex-start;
    max-width: none; max-height: calc(100% - 24px); overflow-y: auto; overflow-x: hidden;
    transition: right .25s cubic-bezier(.4,0,.2,1);
    pointer-events: none;
  }
  #graph-wrap.report-open #family-pills {
    right: max(calc(var(--report-width) + var(--overlay-gutter)), var(--toolbar-clearance));
  }
  .fpill {
    padding: 2px 8px; border-radius: 10px; cursor: pointer; font-size: 10px;
    border: 1px solid; backdrop-filter: blur(4px);
    background: rgba(13,15,20,.85); transition: opacity .15s, background .15s;
    letter-spacing: .05em; pointer-events: all; white-space: nowrap;
  }
  .fpill.active { opacity: 1; }
  .fpill.inactive { opacity: .4; }
  .fpill.fpill-all { border-color: var(--text-dim); color: var(--text-dim); }
  .fpill.fpill-all.active { border-color: var(--text); color: var(--text); }

  /* ── Toolbar ── */
  #toolbar {
    position: absolute; top: 12px; right: 14px;
    display: flex; gap: 8px; align-items: center; z-index: 10;
    transition: right .25s cubic-bezier(.4,0,.2,1);
  }
  #graph-wrap.report-open #toolbar { right: calc(var(--report-width) + 14px); }

  .tb-btn {
    padding: 5px 12px; border-radius: 4px; cursor: pointer;
    font-family: inherit; font-size: 11px; letter-spacing: .06em;
    border: 1px solid var(--border); background: rgba(13,15,20,.85);
    color: var(--text); backdrop-filter: blur(4px);
    transition: border-color .15s;
  }
  .tb-btn:hover { border-color: var(--accent); }
  .tb-btn.active { border-color: var(--accent); color: var(--accent); }

  /* ── UMAP cluster controls bar (below canvas, not overlaid) ── */
  #umap-controls {
    display: none;
    position: absolute; bottom: 0; left: 0; right: 0; z-index: 11;
    padding: 6px 12px; gap: 6px; align-items: center;
    background: rgba(13,15,20,.72); backdrop-filter: blur(4px);
    border-top: 1px solid var(--border);
  }
  #umap-controls.umap-visible { display: flex; }
  #umap-cluster-input {
    background: rgba(13,15,20,.88); border: 1px solid var(--border);
    color: var(--text); padding: 5px 10px; border-radius: 4px;
    font-family: inherit; font-size: 12px; width: 120px; outline: none;
    backdrop-filter: blur(4px);
  }
  #umap-cluster-input:focus { border-color: var(--accent); }
  #umap-cluster-input::placeholder { color: var(--text-dim); }
  #umap-labels-btn {
    padding: 5px 10px; border-radius: 4px; cursor: pointer;
    font-family: inherit; font-size: 11px; letter-spacing: .06em;
    border: 1px solid var(--border); background: rgba(13,15,20,.88);
    color: var(--text); backdrop-filter: blur(4px);
    transition: border-color .15s;
    white-space: nowrap;
  }
  #umap-labels-btn:hover { border-color: var(--accent); }
  #umap-labels-btn.active { border-color: var(--accent); color: var(--accent); }

  /* ── Loading overlay ── */
  #loading {
    position: absolute; inset: 0; display: flex;
    align-items: center; justify-content: center;
    background: var(--bg); z-index: 20; flex-direction: column; gap: 12px;
  }
  #loading .spinner {
    width: 36px; height: 36px; border: 3px solid var(--border);
    border-top-color: var(--accent); border-radius: 50%;
    animation: spin .8s linear infinite;
  }
  #loading p { color: var(--text-dim); font-size: 12px; }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* ── Editor modal ── */
  #editor-modal {
    display: none; position: fixed; inset: 0; z-index: 100;
    background: rgba(0,0,0,.72); align-items: center; justify-content: center;
  }
  #editor-modal.open { display: flex; }
  .modal-box {
    background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
    width: 740px; max-width: 96vw; max-height: 82vh;
    display: flex; flex-direction: column; padding: 20px; gap: 12px;
  }
  #modal-title { font-size: 13px; color: var(--accent); letter-spacing: .06em; }
  #modal-subtitle { font-size: 10px; color: var(--text-dim); margin-top: -6px; }
  #modal-textarea {
    flex: 1; background: var(--bg); color: var(--text); font-family: inherit;
    font-size: 11px; border: 1px solid var(--border); border-radius: 4px;
    padding: 10px; resize: none; min-height: 320px; outline: none; line-height: 1.6;
    tab-size: 2;
  }
  #modal-textarea:focus { border-color: var(--border); }
  .modal-footer { display: flex; gap: 8px; justify-content: flex-end; align-items: center; }
  #modal-status { font-size: 11px; color: var(--text-dim); flex: 1; }

  /* ── Toast ── */
  #toast {
    position: fixed; bottom: 20px; right: 20px; z-index: 200;
    padding: 8px 16px; border-radius: 4px; font-size: 12px;
    background: var(--surface2); border: 1px solid var(--border); color: var(--text);
    opacity: 0; pointer-events: none;
    transition: opacity .2s;
  }
  #toast.visible { opacity: 1; }
  #toast.error { border-color: var(--danger); color: var(--danger); }

  /* ── Version badge (graph overlay, bottom-right) ── */
  #version-badge {
    position: absolute; bottom: 12px; right: var(--overlay-gutter);
    font-size: 11px; letter-spacing: .08em;
    color: var(--text-dim); opacity: .6;
    pointer-events: none; user-select: none; z-index: 10;
  }

  /* scrollbar */
  ::-webkit-scrollbar { width: 5px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }

  /* ── Family report slide-in panel ── */
  #family-report-panel {
    position: absolute; top: 0; right: 0; bottom: 0;
    width: var(--report-width);
    background: rgba(19,22,30,.97);
    border-left: 1px solid var(--border);
    backdrop-filter: blur(8px);
    display: flex; flex-direction: column;
    transform: translateX(100%);
    transition: transform .25s cubic-bezier(.4,0,.2,1);
    z-index: 15; overflow: hidden;
  }
  #family-report-panel.open { transform: translateX(0); }

  #family-report-header {
    padding: 10px 16px; border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between;
    flex-shrink: 0;
  }
  #family-report-title { font-size: 13px; color: var(--accent); letter-spacing: .1em; }
  #family-report-close {
    background: none; border: none; color: var(--text-dim);
    cursor: pointer; font-size: 14px; padding: 2px 6px; line-height: 1;
  }
  #family-report-close:hover { color: var(--text); }

  #family-report-body {
    flex: 1; overflow-y: auto; padding: 16px 20px;
    font-size: 12px; line-height: 1.7; color: var(--text);
  }
  #family-report-body h1 { font-size: 15px; color: var(--accent); margin: 0 0 10px; }
  #family-report-body h2 { font-size: 13px; color: var(--text); margin: 16px 0 6px; border-bottom: 1px solid var(--border); padding-bottom: 3px; }
  #family-report-body h3 { font-size: 12px; color: var(--text-dim); margin: 12px 0 4px; }
  #family-report-body p  { margin: 0 0 8px; }
  #family-report-body code { background: var(--surface2); padding: 1px 5px; border-radius: 3px; font-family: inherit; font-size: 11px; }
  #family-report-body pre { background: var(--bg); border: 1px solid var(--border); border-radius: 4px; padding: 10px; overflow-x: auto; margin: 8px 0; }
  #family-report-body pre code { background: none; padding: 0; font-size: 10px; }
  #family-report-body table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 11px; }
  #family-report-body th, #family-report-body td { border: 1px solid var(--border); padding: 4px 8px; text-align: left; }
  #family-report-body th { background: var(--surface2); color: var(--text-dim); }
  #family-report-body a  { color: var(--accent); text-decoration: none; }
  #family-report-body a:hover { text-decoration: underline; }
  #family-report-body hr { border: none; border-top: 1px solid var(--border); margin: 12px 0; }
  #family-report-body ul, #family-report-body ol { padding-left: 18px; margin: 0 0 8px; }
  #family-report-body li { margin: 2px 0; }
  #family-report-body blockquote { border-left: 3px solid var(--border); padding-left: 10px; color: var(--text-dim); margin: 8px 0; }

  /* ── Analytics ── */
  .analytics-tabs {
    display: flex; gap: 0; margin-bottom: 20px; border-bottom: 1px solid var(--border);
  }
  .analytics-tab {
    padding: 8px 20px; font: 600 11px/1 inherit; letter-spacing: .08em;
    text-transform: uppercase; color: var(--text-dim); background: none; border: none;
    border-bottom: 2px solid transparent; cursor: pointer; transition: all .15s;
  }
  .analytics-tab:hover { color: var(--text); }
  .analytics-tab.active { color: var(--accent); border-bottom-color: var(--accent); }
  .analytics-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
    max-width: 1400px;
  }
  .chart-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }
  .chart-card h3 {
    color: var(--accent);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 1px;
    margin: 0 0 12px 0;
    font-weight: 600;
  }
  #pipeline-summary {
    display: flex; gap: 12px; margin-bottom: 12px; flex-wrap: wrap;
  }
  #pipeline-summary .ps-item {
    font-size: 11px; color: var(--text-dim);
  }
  #pipeline-summary .ps-item b {
    font-weight: 600;
  }
  #pipeline-table {
    max-height: 420px; overflow-y: auto;
  }
  #pipeline-table table {
    width: 100%; border-collapse: collapse; font-size: 11px;
  }
  #pipeline-table th {
    text-align: left; padding: 4px 8px; color: var(--text-dim); font-weight: normal;
    border-bottom: 2px solid var(--border); cursor: pointer; white-space: nowrap;
  }
  #pipeline-table td {
    padding: 4px 8px; border-bottom: 1px solid var(--border);
  }
  .status-pill {
    display: inline-block; padding: 1px 6px; border-radius: 3px; font-size: 9px;
    font-weight: 600; letter-spacing: .5px; text-transform: uppercase;
  }
  .status-published  { background: rgba(79,239,142,.15); color: #4fef8e; }
  .status-confirmed  { background: rgba(79,142,247,.15); color: #4f8ef7; }
  .status-pending_re { background: rgba(239,184,79,.15); color: #efb84f; }
  .status-retracted  { background: rgba(239,90,90,.15);  color: #ef5a5a; }
  .retracted-name { text-decoration: line-through; color: var(--text-dim); }

  /* Keep the graph overlays usable when the graph viewport is narrow. */
  @media (max-width: 560px) {
    #family-pills {
      max-height: calc(100% - 28px);
      scrollbar-width: thin;
    }
    #graph-wrap.report-open #family-pills {
      overflow-y: auto;
    }
  }

  @container (max-width: 720px) {
    #family-pills {
      flex-wrap: nowrap;
      max-height: 32px;
      overflow-x: auto;
      overflow-y: hidden;
      align-items: center;
      scrollbar-width: thin;
    }
  }

  /* ── Filter panel (corpus table) ── */
  .filter-panel {
    display: flex; flex-direction: column; gap: 5px;
    margin-bottom: 10px; padding: 6px 10px;
    background: var(--surface); border: 1px solid var(--border); border-radius: 6px;
  }
  .filter-panel-row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  #chip-row:empty { display: none; }
  /* ── Query input: highlight backdrop + autocomplete ── */
  #corpus-q-wrap {
    position: relative; flex: 1; min-width: 180px;
  }
  #corpus-q-main {
    width: 100%; box-sizing: border-box;
    background: var(--surface2); border: 1px solid var(--border);
    color: transparent; caret-color: #e8ecff;
    padding: 5px 10px; border-radius: 4px;
    font-family: inherit; font-size: 11px; outline: none;
    position: relative; z-index: 2;
  }
  #corpus-q-main:focus { border-color: var(--accent); }
  #corpus-q-main::placeholder { color: var(--text-dim); }
  #corpus-q-hl {
    position: absolute; top: 0; left: 0; right: 0; bottom: 0;
    padding: 5px 10px; border-radius: 4px;
    font-family: inherit; font-size: 11px; line-height: normal;
    white-space: pre; overflow: hidden; pointer-events: none;
    z-index: 1; display: flex; align-items: center;
  }
  .qs-key     { color: var(--accent); }
  .qs-tag-key { color: #e0a040; }
  .qs-det-key { color: #e06060; }
  .qs-fam-key { color: #60c080; }
  .qs-rule-val { color: #9ec8f0; }
  .qs-tag-val  { color: #f0d090; }
  .qs-det-val  { color: #f09090; }
  .qs-fam-val  { color: #90e0a0; }
  .qs-bare     { color: #e8ecff; }
  #corpus-q-ac {
    display: none; position: absolute; top: 100%; left: 0; right: 0; z-index: 100;
    background: var(--surface); border: 1px solid var(--border); border-radius: 4px;
    box-shadow: 0 4px 16px rgba(0,0,0,.55); margin-top: 2px;
    max-height: 180px; overflow-y: auto;
  }
  .ac-item {
    padding: 3px 10px; font-size: 11px; cursor: pointer; white-space: nowrap;
  }
  .ac-item:hover, .ac-item.ac-active { background: var(--surface2); }
  .det-btn {
    padding: 2px 10px; border-radius: 3px; cursor: pointer;
    font-family: inherit; font-size: 10px; letter-spacing: .05em;
    border: 1px solid var(--border); background: var(--surface2); color: var(--text-dim);
    transition: all .15s;
  }
  .det-btn:hover { border-color: var(--accent); color: var(--text); }
  .det-btn.active { border-color: var(--accent); color: var(--accent); background: rgba(79,142,247,.12); }
  .filter-chip {
    display: inline-flex; align-items: center; gap: 4px;
    padding: 2px 8px; border-radius: 10px; font-size: 10px;
    background: rgba(79,142,247,.12); border: 1px solid var(--accent); color: var(--accent);
  }
  .filter-chip button {
    background: none; border: none; color: var(--accent); cursor: pointer;
    font-size: 11px; padding: 0 2px; line-height: 1;
  }
  .filter-dropdown-wrap { position: relative; }
  .filter-dropdown {
    position: absolute; top: 100%; left: 0; z-index: 50; margin-top: 4px;
    background: var(--surface); border: 1px solid var(--border); border-radius: 5px;
    box-shadow: 0 4px 16px rgba(0,0,0,.5); min-width: 220px; max-height: 320px;
    overflow-y: auto; padding: 0 0 4px;
  }
  .dd-top-row {
    display: flex; justify-content: space-between; align-items: center;
    padding: 6px 10px 4px; border-bottom: 1px solid var(--border);
    font-size: 10px; color: var(--text-dim);
  }
  .dd-clear-link {
    color: var(--accent); cursor: pointer; font-size: 10px;
  }
  .dd-clear-link:hover { text-decoration: underline; }
  .dd-group-header {
    padding: 6px 12px 2px; font-size: 10px; letter-spacing: .08em;
    color: var(--accent); font-weight: 600;
    border-bottom: 1px solid var(--border); margin-top: 4px;
  }
  .dd-group-header:first-child { margin-top: 0; }
  .dd-item {
    padding: 4px 12px; cursor: pointer; font-size: 11px;
    display: flex; align-items: center; gap: 7px;
  }
  .dd-item:hover { background: var(--surface2); }
  .dd-item input[type=checkbox] { accent-color: var(--accent); cursor: pointer; }
  .dd-badge {
    margin-left: auto; font-size: 9px; padding: 1px 5px;
    border-radius: 8px; background: var(--surface2); color: var(--text-dim);
    border: 1px solid var(--border);
  }
  /* Row expansion */
  .row-expand {
    background: var(--surface);
    padding: 14px 20px;
  }
  .expand-header-row {
    display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px;
  }
  .expand-section { margin-top: 10px; }
  .expand-section-label {
    font-size: 10px; letter-spacing: .1em; color: var(--text-dim);
    text-transform: uppercase; margin-bottom: 4px;
    border-bottom: 1px solid var(--border); padding-bottom: 3px;
  }
  .expand-actions {
    display: flex; gap: 8px; margin-top: 12px; flex-wrap: wrap;
  }
  .expand-btn {
    padding: 4px 12px; border-radius: 4px; cursor: pointer;
    font-family: inherit; font-size: 11px; letter-spacing: .05em;
    border: 1px solid var(--border); background: var(--surface2); color: var(--text);
    text-decoration: none; transition: border-color .15s;
  }
  .expand-btn:hover { border-color: var(--accent); color: var(--accent); }
  .scan-text-pre {
    background: var(--bg); border: 1px solid var(--border); border-radius: 4px;
    padding: 8px; font-size: 10px; max-height: 200px; overflow-y: auto;
    white-space: pre-wrap; word-break: break-all; margin-top: 6px; line-height: 1.5;
  }
</style>
</head>
<body>
<div id="layout">

  <!-- ── Sidebar ── -->
  <div id="sidebar">
    <div id="sidebar-header">
      <div style="display:flex;align-items:center;width:100%;justify-content:center">
        <img src="/logo.svg" alt="CAIRN" onerror="this.style.display='none'" style="width:75%;height:auto">
      </div>
      <div id="orb-stack">
        <span class="orb-wrap">
          <button class="orb-btn" id="btn-analytics" title="Analytics"><svg width="14" height="14" viewBox="0 0 14 14" fill="none" xmlns="http://www.w3.org/2000/svg"><rect x="0" y="8" width="3" height="6" rx="0.5" fill="#4f8ef7"/><rect x="4" y="4" width="3" height="10" rx="0.5" fill="#4f8ef7"/><rect x="8" y="1" width="3" height="13" rx="0.5" fill="#4f8ef7"/><rect x="0" y="13.5" width="11" height="0.5" fill="#4f8ef7" opacity="0.4"/></svg></button>
          <span class="orb-glow"></span>
        </span>
        <span class="orb-wrap">
          <button class="orb-btn" id="btn-demo" title="Orbit mode"><canvas id="demo-orb-canvas" width="22" height="22"></canvas></button>
          <span class="orb-glow" id="demo-orb-glow"></span>
        </span>
        <span class="orb-wrap">
          <button class="orb-btn" id="btn-table" title="Table view"><svg width="14" height="14" viewBox="0 0 14 14" fill="none" xmlns="http://www.w3.org/2000/svg" opacity="0.55"><rect x="0.5" y="0.5" width="13" height="13" rx="1" stroke="#4ff7b6" stroke-width="1" fill="none"/><line x1="0.5" y1="4.5" x2="13.5" y2="4.5" stroke="#4ff7b6" stroke-width="1"/><line x1="0.5" y1="8.5" x2="13.5" y2="8.5" stroke="#4ff7b6" stroke-width="0.75" stroke-opacity="0.6"/><line x1="5.5" y1="4.5" x2="5.5" y2="13.5" stroke="#4ff7b6" stroke-width="0.75" stroke-opacity="0.6"/></svg></button>
          <span class="orb-glow" id="table-orb-glow"></span>
        </span>
      </div>
      <div id="stats">
        <div class="stat"><div class="n" id="stat-samples">—</div><div class="l">SAMPLES</div></div>
        <div class="stat"><div class="n" id="stat-families">—</div><div class="l">FAMILIES</div></div>
        <div class="stat"><div class="n" id="stat-rules">—</div><div class="l">RULES</div></div>
        <div class="stat"><div class="n" id="stat-edges">—</div><div class="l">EDGES</div></div>
      </div>
    </div>

    <div id="controls">
      <input id="search" type="text" placeholder="Search SHA256, family, rule, domain…" autocomplete="off">
      <div class="toggle-row" id="type-toggles">
        <div class="tog tog-sample active"   data-type="sample">SAMPLE</div>
        <div class="tog tog-rule active"     data-type="yara_rule">RULE</div>
        <div class="tog tog-filter active"   data-type="acquisition_filter">FILTER</div>
        <div class="tog tog-provider active" data-type="provider">PROVIDER</div>
        <div class="tog tog-imphash active"  data-type="imphash">IMPHASH</div>
        <div class="tog tog-domain active"   data-type="domain">DOMAIN</div>
        <div class="tog tog-cert active"      data-type="cert">CERT</div>
        <div class="tog tog-submitter active" data-type="submitter">SUBMITTER</div>
      </div>
      <div style="display:flex;align-items:center;gap:8px;margin-top:4px">
        <label for="submitter-max" style="font-size:10px;color:var(--text-dim);white-space:nowrap;letter-spacing:.06em">SUBMITTER MAX</label>
        <input id="submitter-max" type="number" min="1" placeholder="∞"
          style="width:64px;background:var(--surface2);border:1px solid var(--border);color:var(--text);padding:3px 6px;border-radius:3px;font-family:inherit;font-size:11px;outline:none">
      </div>
      <!-- Row 1: data filters + hull visualization -->
      <div class="btn-row">
        <button class="btn" id="btn-t3">T3 ONLY</button>
        <button class="btn" id="btn-substrate">SUBSTRATE</button>
        <button class="btn active" id="btn-hull">HULL</button>
      </div>
      <!-- Row 2: graph / navigation controls -->
      <div class="btn-row">
        <button class="btn" id="btn-reset">Reset</button>
        <button class="btn" id="btn-3d">3D</button>
        <button class="btn" id="btn-reheat">Reheat</button>
        <button class="btn" id="btn-flat">FLAT</button>
        <button class="btn" id="btn-umap">UMAP</button>
      </div>
      <button class="btn" id="btn-clear-filters">CLEAR FILTERS</button>
      <button id="btn-sidebar-hide">◀ HIDE PANEL</button>
    </div>

    <!-- Rules section -->
    <!-- Filters editor section -->
    <div class="editor-section" id="filters-section">
      <div class="editor-section-header" id="filters-toggle">
        ACQ FILTERS <span class="chevron" id="filters-chevron">▸</span>
      </div>
      <div class="editor-section-body" id="filters-body" style="display:none">
        <div id="filters-list"></div>
      </div>
    </div>

    <div class="editor-section" id="rules-section">
      <div class="editor-section-header" id="rules-toggle">
        YARA RULES <span class="chevron" id="rules-chevron">▸</span>
      </div>
      <div class="editor-section-body" id="rules-body" style="display:none">
        <div id="rules-list"></div>
      </div>
    </div>

    <!-- Providers section -->
    <div class="editor-section" id="providers-section">
      <div class="editor-section-header" id="providers-toggle">
        PROVIDERS <span class="chevron" id="providers-chevron">▸</span>
      </div>
      <div class="editor-section-body" id="providers-body" style="display:none">
        <div id="providers-list"></div>
      </div>
    </div>

  </div>

  <!-- ── Graph area ── -->
  <div id="graph-wrap">
    <button id="btn-collapse" title="Toggle sidebar">◀</button>
    <img id="demo-logo" src="/logo.svg" alt="">
    <div id="detail-panel">
      <div id="detail-header">
        <span id="detail-title">Inspect</span>
        <button id="detail-close">✕</button>
      </div>
      <div id="detail"></div>
    </div>
    <div id="loading"><div class="spinner"></div><p>Loading graph…</p></div>
    <div id="graph-canvas"></div>
    <canvas id="umap-canvas" style="display:none;position:absolute;top:0;left:0;width:100%;height:100%;"></canvas>
    <div id="umap-controls">
      <input id="umap-cluster-input" type="text" placeholder="cluster #…" autocomplete="off">
      <button id="umap-labels-btn">LABELS</button>
    </div>
    <div id="umap-tooltip" style="display:none;position:fixed;background:var(--surface);border:1px solid var(--border);padding:4px 8px;font:11px monospace;pointer-events:none;z-index:30;max-width:320px;word-break:break-all;"></div>
    <div id="graph-3d"></div>
    <div id="graph-3d-labels" style="position:absolute;inset:0;pointer-events:none;overflow:hidden;z-index:5;display:none"></div>
    <div id="family-pills"></div>
    <details id="graph-legend" open>
      <summary>LEGEND</summary>
      <div class="legend-grid">
        <span class="legend-item"><i class="legend-dot" style="background:var(--c-sample)"></i>sample</span>
        <span class="legend-item"><i class="legend-dot" style="background:var(--c-rule)"></i>rule</span>
        <span class="legend-item"><i class="legend-dot" style="background:var(--c-filter)"></i>filter</span>
        <span class="legend-item"><i class="legend-dot" style="background:var(--c-provider)"></i>provider</span>
        <span class="legend-item"><i class="legend-dot" style="background:var(--c-imphash)"></i>imphash</span>
        <span class="legend-item"><i class="legend-dot" style="background:var(--c-domain)"></i>domain</span>
        <span class="legend-item"><i class="legend-dot" style="background:var(--c-cert)"></i>certificate</span>
        <span class="legend-item"><i class="legend-dot" style="background:var(--c-submitter)"></i>submitter</span>
      </div>
    </details>

    <!-- ── Family report panel ── -->
    <div id="family-report-panel">
      <div id="family-report-header">
        <span id="family-report-title"></span>
        <button id="family-report-close">✕</button>
      </div>
      <div id="family-report-body"></div>
    </div>

    <div id="toolbar">
      <button class="tb-btn" id="btn-focus" style="display:none">Focus 2-hop</button>
      <span id="node-count" style="color:var(--text-dim);font-size:11px;"></span>
    </div>

    <div id="version-badge">CAIRN <!-- CAIRN_VERSION --></div>

    <div id="corpus-wrap" style="display:none;position:absolute;inset:0;overflow-y:auto;background:var(--bg);padding:16px 20px;z-index:5"></div>
    <div id="analytics-wrap" style="display:none;position:absolute;inset:0;overflow-y:auto;background:var(--bg);padding:24px;z-index:5">
      <div class="analytics-tabs">
        <button class="analytics-tab active" data-atab="corpus">Corpus Analytics</button>
        <button class="analytics-tab" data-atab="frontier">Frontier Progression</button>
      </div>

      <!-- ── Corpus Analytics tab ── -->
      <div class="analytics-pane" id="atab-corpus">
        <div class="analytics-grid">
          <div class="chart-card" id="card-funnel">
            <h3>Attribution Funnel</h3>
            <canvas id="chart-funnel"></canvas>
          </div>
          <div class="chart-card" id="card-pipeline">
            <h3>Family Pipeline <span class="filter-badge" id="pipeline-filter-badge">✕ clear</span></h3>
            <div id="pipeline-summary"></div>
            <div id="pipeline-table"></div>
          </div>
          <div class="chart-card" id="card-archetype">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
              <h3 style="margin:0">Archetype Distribution</h3>
              <button class="scale-toggle" id="arch-scale-toggle">LOG</button>
            </div>
            <canvas id="chart-archetype"></canvas>
          </div>
          <div class="chart-card" id="card-timeline">
            <div style="display:flex;align-items:center;justify-content:space-between">
              <h3 style="margin:0">Corpus Timeline</h3>
              <button class="scale-toggle" id="timeline-reset-zoom" style="display:none">RESET ZOOM</button>
            </div>
            <canvas id="chart-timeline"></canvas>
            <div style="font-size:9px;color:var(--text-dim);margin-top:4px;letter-spacing:.04em">Click-drag to zoom · double-click to reset</div>
          </div>
          <div class="chart-card" id="card-filetype">
            <h3>Platform / File Type</h3>
            <canvas id="chart-filetype"></canvas>
          </div>
          <div class="chart-card" id="card-detection">
            <h3>Detection Distribution</h3>
            <canvas id="chart-detection"></canvas>
          </div>
          <div class="chart-card" id="card-yield" style="grid-column:span 2">
            <h3>Rule Yield Matrix</h3>
            <div id="yield-scroll" style="max-height:420px;overflow-y:auto"><canvas id="chart-yield"></canvas></div>
          </div>
          <div class="chart-card" id="card-scatter" style="grid-column:span 2">
            <div style="display:flex;align-items:center;justify-content:space-between">
              <h3 style="margin:0">Detection × Time</h3>
              <button class="scale-toggle" id="scatter-reset-zoom" style="display:none">RESET ZOOM</button>
            </div>
            <canvas id="chart-scatter"></canvas>
            <div style="font-size:9px;color:var(--text-dim);margin-top:4px;letter-spacing:.04em">Click-drag to zoom · double-click to reset · click a point to filter pipeline</div>
          </div>
          <div class="chart-card" id="card-heatmap" style="grid-column:span 2">
            <h3>Rule Activity Heatmap</h3>
            <div style="overflow-x:auto"><canvas id="chart-heatmap"></canvas></div>
          </div>
        </div>
      </div>

      <!-- ── Frontier Progression tab ── -->
      <div class="analytics-pane" id="atab-frontier" style="display:none">
        <div class="analytics-grid">
          <div class="chart-card" style="grid-column:span 2">
            <h3>Archetype Density Over Time</h3>
            <div style="font-size:10px;color:var(--text-dim);margin-bottom:8px">Family first-confirmed dates by archetype — concentration shows the frontier hardening</div>
            <canvas id="chart-density"></canvas>
          </div>
          <div class="chart-card">
            <h3>Variant Velocity</h3>
            <div style="font-size:10px;color:var(--text-dim);margin-bottom:8px">Sample count growth per archetype over time</div>
            <canvas id="chart-velocity"></canvas>
          </div>
          <div class="chart-card">
            <h3>Provider Diversity</h3>
            <div style="font-size:10px;color:var(--text-dim);margin-bottom:8px">Provider usage across archetypes</div>
            <canvas id="chart-provider-diversity"></canvas>
          </div>
          <div class="chart-card" style="grid-column:span 2">
            <h3>A7 Sophistication Ladder</h3>
            <div style="font-size:10px;color:var(--text-dim);margin-bottom:8px">LLM execution role — generative (content/code) vs directive (autonomous tool dispatch)</div>
            <div id="a7-ladder"></div>
          </div>
        </div>
      </div>
    </div>
  </div>

</div>

<!-- ── Editor modal ── -->
<div id="editor-modal">
  <div class="modal-box">
    <div id="modal-title"></div>
    <div id="modal-subtitle"></div>
    <textarea id="modal-textarea" spellcheck="false"></textarea>
    <div class="modal-footer">
      <span id="modal-status"></span>
      <button class="btn" id="modal-cancel">Cancel</button>
      <button class="btn primary" id="modal-save">Save to disk</button>
    </div>
  </div>
</div>

<!-- ── Toast ── -->
<div id="toast"></div>

<script src="https://unpkg.com/force-graph@1.43.5/dist/force-graph.min.js"></script>
<script src="https://unpkg.com/3d-force-graph@1.73.4/dist/3d-force-graph.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/marked@9/marked.min.js"></script>
<script>
// ── Palette ──────────────────────────────────────────────────────────────────
const NODE_COLOR = {
  sample:             '#4f8ef7',
  yara_rule:          '#7c5aef',
  acquisition_filter: '#4fef8e',
  provider:           '#efb84f',
  imphash:            '#ef8e4f',
  domain:             '#ef5a9a',
  cert:               '#c084fc',
  submitter:          '#38bdf8',
};

// Derive a stable, visually-distinct family color from the family name.
// Uses the full 360° hue range (so every family gets a different color) but at
// reduced saturation (~55–65%) vs node-type colors (~80–85%).  The saturation
// difference means a family sample node at hue 334° looks like "dusty rose"
// while the domain node at the same hue looks vivid pink — distinguishable in
// context, and labels "(N det)" vs domain hostname reinforce the difference.
function familyColorFromName(name) {
  let h = 5381;
  for (let i = 0; i < name.length; i++) h = ((h << 5) + h + name.charCodeAt(i)) >>> 0;
  const hue = h % 360;
  const sat = 55 + ((h >>> 8)  % 12); // 55–66 %  (node types: ~80–85 %)
  const lit = 58 + ((h >>> 16) % 10); // 58–67 %
  return `hsl(${hue}, ${sat}%, ${lit}%)`;
}

const EDGE_COLOR = {
  matched_rule:       'rgba(124,90,239,.45)',
  acquired_by:        'rgba(79,239,142,.3)',
  references_provider:'rgba(239,184,79,.4)',
  shares_imphash:     'rgba(239,142,79,.35)',
  communicates_with:  'rgba(239,90,154,.3)',
  shares_cert:        'rgba(192,132,252,.35)',
  submitted_by:       'rgba(56,189,248,.35)',
};

// ── State ────────────────────────────────────────────────────────────────────
let gData = { nodes: [], links: [] };
let graph2d, graph3d;
let is3d = false;
let activeTypes = new Set(['sample','yara_rule','acquisition_filter','provider','imphash','domain','cert','submitter']);
let familyColorMap = {};
let highlightNodes = new Set();
let highlightLinks = new Set();
let selectedNode = null;
let activeFamilyFilter = null;   // last-clicked (for report panel)
let activeFamilyFilters = new Set(); // all active families
let activeRuleFilter = null;
let activeProviderFilter = null;
let t3OnlyMode = false;
let flatMode = false;
let substrateMode = false;
let focusMode = false;
let focusNodeId = null;
let hullVisible = true;
let submitterMaxCount = Infinity;
let isUmapMode = false;
let umapData = null;          // [{sha256, x, y, cluster_id, family}]
let umapRenderedPts = [];     // [{cx, cy, sha256, family, cluster_id}] for hit testing
let umapSelectedSha = null;   // sha256 of currently selected dot
let isTableMode = false;
let isAnalyticsMode = false;
let isDemoMode = false;
let demoState = null; // saved state before entering demo mode
let analyticsCache = null;
let analyticsCharts = {};
let samplesCache = null;
let rulesLoaded = false, filtersLoaded = false, providersLoaded = false;
let reportPanelOpen = false;
let modalPostUrl = '', modalScrollTarget = '';

// Computed during processGraph
let ruleHitSamples = {};   // "rule:T3-X" → Set of sample ids
let providerSamples = {};  // "provider:x" → Set of sample ids

// ── Boot ─────────────────────────────────────────────────────────────────────
fetch('/api/graph')
  .then(r => r.json())
  .then(raw => {
    document.getElementById('loading').style.display = 'none';
    processGraph(raw);
    initGraph2d();
    updateStats();
    renderFamilyPills();
  })
  .catch(e => {
    document.getElementById('loading').innerHTML = `<p style="color:var(--danger)">Failed to load graph: ${e}</p>`;
  });

// Prefetch analytics in background for orb sparkline (non-blocking)
fetch('/api/analytics').then(r => r.json()).then(data => {
  analyticsCache = data;

}).catch(() => {});

function processGraph(raw) {
  ruleHitSamples = {};
  providerSamples = {};

  const nodeMap = {};
  for (const n of raw.nodes) {
    if (n.type === 'sample' && n.family) {
      if (!familyColorMap[n.family]) {
        familyColorMap[n.family] = familyColorFromName(n.family);
      }
      n._color = familyColorMap[n.family];
    } else {
      n._color = NODE_COLOR[n.type] || '#3a3f52';
    }
    nodeMap[n.id] = n;
  }

  const links = raw.edges.map(e => {
    // Accumulate rule and provider hit maps
    if (e.type === 'matched_rule') {
      if (!ruleHitSamples[e.target]) ruleHitSamples[e.target] = new Set();
      ruleHitSamples[e.target].add(e.source);
    }
    if (e.type === 'references_provider') {
      if (!providerSamples[e.target]) providerSamples[e.target] = new Set();
      providerSamples[e.target].add(e.source);
    }
    return {
      source: e.source, target: e.target,
      type: e.type, weight: e.weight || 1,
      _color: EDGE_COLOR[e.type] || 'rgba(255,255,255,.15)',
    };
  });

  // Stamp _hasT3 on sample nodes
  const t3SampleIds = new Set();
  for (const [ruleId, sids] of Object.entries(ruleHitSamples)) {
    if (ruleId.startsWith('rule:T3-')) for (const s of sids) t3SampleIds.add(s);
  }
  for (const n of raw.nodes) {
    if (n.type === 'sample') n._hasT3 = t3SampleIds.has(n.id);
  }

  gData = { nodes: raw.nodes, links };
}

// ── 2D graph ─────────────────────────────────────────────────────────────────
function initGraph2d() {
  const filtered = filteredData();
  graph2d = ForceGraph()(document.getElementById('graph-canvas'))
    .graphData(filtered)
    .nodeId('id')
    .nodeLabel(n => `${n.label || n.id}${n.type === 'sample' ? ` (${n.detections ?? '?'} det)` : ''}`)
    .nodeColor(nodeColorFn)
    .nodeRelSize(4)
    .nodeVal(nodeValFn)
    .linkColor(linkColorFn)
    .linkWidth(linkWidthFn)
    .linkDirectionalParticles(linkParticlesFn)
    .linkDirectionalParticleWidth(2)
    .linkDirectionalParticleColor(l => l._color)
    .onNodeClick(onNodeClick)
    .onBackgroundClick(() => clearHighlight())
    .backgroundColor('#0d0f14')
    .width(document.getElementById('graph-wrap').clientWidth)
    .height(document.getElementById('graph-wrap').clientHeight)
    .onRenderFramePost(drawFamilyHulls);
  updateNodeCount(filtered);
  if (flatMode) applyForceLayout();
}

// ── 3D graph ─────────────────────────────────────────────────────────────────
function initGraph3d() {
  const filtered = filteredData();
  const el = document.getElementById('graph-3d');
  el.style.display = 'block';
  document.getElementById('graph-canvas').style.display = 'none';
  graph3d = ForceGraph3D()(el)
    .graphData(filtered)
    .nodeId('id')
    .nodeLabel(n => `${n.label || n.id}${n.type === 'sample' ? ` (${n.detections ?? '?'} det)` : ''}`)
    .nodeColor(nodeColorFn)
    .nodeRelSize(4)
    .nodeVal(nodeValFn)
    .linkColor(linkColorFn)
    .linkWidth(linkWidthFn)
    .linkOpacity(0.8)
    .linkDirectionalParticles(linkParticlesFn)
    .linkDirectionalParticleWidth(2)
    .linkDirectionalParticleColor(l => l._color)
    .onNodeClick(onNodeClick)
    .onBackgroundClick(() => clearHighlight())
    .backgroundColor('#0d0f14')
    .width(el.clientWidth)
    .height(el.clientHeight)
    .onEngineStop(() => compute3dFamilyCentroids());
  updateNodeCount(filtered);
  if (flatMode) applyForceLayout();
  setTimeout(() => compute3dFamilyCentroids(), 3000);
  start3dLabelLoop();
}

function applyForceLayout() {
  const g = currentGraph();
  if (!g) return;
  if (flatMode) {
    if (g.d3Force('charge')) g.d3Force('charge').strength(-300);
    if (g.d3Force('link'))   g.d3Force('link').distance(120).strength(0.3);
  } else {
    if (g.d3Force('charge')) g.d3Force('charge').strength(-30);
    if (g.d3Force('link'))   g.d3Force('link').distance(30);
  }
  if (g.d3ReheatSimulation) g.d3ReheatSimulation();
}

let _3dLabelData = []; // [{family, cx, cy, cz, color}]
let _3dLabelLoopRunning = false;

function compute3dFamilyCentroids() {
  _3dLabelData = [];
  if (!graph3d || !is3d) return;
  const data = graph3d.graphData();
  if (!data || !data.nodes) return;

  const familyNodes = {};
  data.nodes.forEach(n => {
    if (n.family && n.x != null) {
      if (!familyNodes[n.family]) familyNodes[n.family] = [];
      familyNodes[n.family].push(n);
    }
  });

  for (const [family, nodes] of Object.entries(familyNodes)) {
    if (nodes.length < 2) continue;
    const cx = nodes.reduce((s, n) => s + (n.x||0), 0) / nodes.length;
    const cz = nodes.reduce((s, n) => s + (n.z||0), 0) / nodes.length;
    const maxY = Math.max(...nodes.map(n => n.y||0));
    const color = familyColorMap[family] || '#8890a0';
    _3dLabelData.push({ family, cx, cy: maxY + 25, cz, color });
  }
}

function start3dLabelLoop() {
  if (_3dLabelLoopRunning) return;
  _3dLabelLoopRunning = true;
  const container = document.getElementById('graph-3d-labels');
  container.style.display = '';

  function tick() {
    if (!is3d || !graph3d) {
      container.style.display = 'none';
      container.innerHTML = '';
      _3dLabelLoopRunning = false;
      return;
    }
    // Rebuild label divs each frame (cheap — typically <30 families)
    container.innerHTML = '';
    const rect = container.getBoundingClientRect();
    for (const d of _3dLabelData) {
      const screen = graph3d.graph2ScreenCoords(d.cx, d.cy, d.cz);
      if (!screen) continue;
      const sx = screen.x, sy = screen.y;
      // Skip if off-screen
      if (sx < -50 || sx > rect.width + 50 || sy < -20 || sy > rect.height + 20) continue;
      const lbl = document.createElement('div');
      lbl.textContent = d.family;
      lbl.style.cssText = `position:absolute;left:${sx}px;top:${sy}px;transform:translate(-50%,-50%);`
        + `font:600 11px Inter,system-ui,sans-serif;color:${d.color};`
        + `text-shadow:0 0 6px rgba(0,0,0,.8),0 0 2px rgba(0,0,0,.9);`
        + `white-space:nowrap;letter-spacing:.06em;opacity:0.9;`;
      container.appendChild(lbl);
    }
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

// ── Node / link accessor fns ──────────────────────────────────────────────────
function nodeColorFn(n) {
  if (highlightNodes.size && !highlightNodes.has(n.id)) return 'rgba(80,85,110,.4)';
  return n._color;
}
function nodeValFn(n) {
  if (n.type === 'sample') return Math.max(1, Math.log2((n.detections || 1) + 1));
  if (n.type === 'yara_rule') return 3;
  if (n.type === 'submitter') return Math.max(1, Math.log2((n.corpus_sample_count || 1) + 1));
  return 2;
}
function linkColorFn(l) {
  if (highlightLinks.size && !highlightLinks.has(l)) return is3d ? 'rgba(255,255,255,.12)' : 'rgba(255,255,255,.04)';
  if (is3d) return boostAlpha(l._color, 1.8);
  return l._color;
}
function boostAlpha(rgba, factor) {
  const m = rgba.match(/rgba?\(([^)]+)\)/);
  if (!m) return rgba;
  const parts = m[1].split(',').map(s => s.trim());
  if (parts.length === 4) parts[3] = Math.min(1, parseFloat(parts[3]) * factor);
  return `rgba(${parts.join(',')})`;
}
function linkWidthFn(l) { return highlightLinks.has(l) ? (is3d ? 3 : 2) : (is3d ? 1.2 : 0.5); }
function linkParticlesFn(l) { return highlightLinks.has(l) ? 4 : 0; }

function refreshGraphAccessors() {
  const g = currentGraph();
  if (!g) return;
  g.nodeColor(nodeColorFn).linkColor(linkColorFn)
   .linkWidth(linkWidthFn).linkDirectionalParticles(linkParticlesFn);
}

// ── Family hull overlay ───────────────────────────────────────────────────────
function convexHull(pts) {
  if (pts.length < 3) return pts.slice();
  let start = 0;
  for (let i = 1; i < pts.length; i++)
    if (pts[i].x < pts[start].x) start = i;
  const hull = [];
  let cur = start;
  do {
    hull.push(pts[cur]);
    let next = (cur + 1) % pts.length;
    for (let i = 0; i < pts.length; i++) {
      const cross = (pts[next].x - pts[cur].x) * (pts[i].y - pts[cur].y)
                  - (pts[next].y - pts[cur].y) * (pts[i].x - pts[cur].x);
      if (cross < 0) next = i;
    }
    cur = next;
  } while (cur !== start && hull.length <= pts.length);
  return hull;
}

function inflateHull(hull, pad) {
  if (!hull.length) return hull;
  const cx = hull.reduce((s, p) => s + p.x, 0) / hull.length;
  const cy = hull.reduce((s, p) => s + p.y, 0) / hull.length;
  return hull.map(p => {
    const dx = p.x - cx, dy = p.y - cy;
    const len = Math.sqrt(dx*dx + dy*dy) || 1;
    return { x: p.x + (dx/len)*pad, y: p.y + (dy/len)*pad };
  });
}

function drawRoundedHull(ctx, pts) {
  if (!pts.length) return;
  ctx.beginPath();
  for (let i = 0; i < pts.length; i++) {
    const prev = pts[(i - 1 + pts.length) % pts.length];
    const cur  = pts[i];
    const next = pts[(i + 1) % pts.length];
    const mx0 = (prev.x + cur.x) / 2, my0 = (prev.y + cur.y) / 2;
    const mx1 = (cur.x + next.x) / 2, my1 = (cur.y + next.y) / 2;
    if (i === 0) ctx.moveTo(mx0, my0);
    else ctx.lineTo(mx0, my0);
    ctx.quadraticCurveTo(cur.x, cur.y, mx1, my1);
  }
  ctx.closePath();
}

function drawFamilyHulls(ctx, globalScale) {
  if (!hullVisible) return;
  const g = currentGraph();
  if (!g || is3d) return;

  // Determine which families to hull:
  //   • Family pill active → hull only the selected families
  //   • T3 ONLY or SUBSTRATE mode → hull all families visible in the current graph
  //   • Otherwise → nothing to hull
  let familiesToHull;
  if (activeFamilyFilters.size) {
    familiesToHull = activeFamilyFilters;
  } else if (t3OnlyMode || substrateMode) {
    familiesToHull = new Set(g.graphData().nodes.filter(n => n.family).map(n => n.family));
  } else {
    return;
  }
  if (!familiesToHull.size) return;

  const gd = g.graphData();
  const nodes = gd.nodes || [];
  const links = gd.links || [];
  const pad = 18 / globalScale;
  // Build id→node map for neighbour lookup
  const nodeById = {};
  nodes.forEach(n => { nodeById[n.id] = n; });
  // Expand hull to 1-hop neighbours only when a specific family pill is active.
  // In T3/substrate mode (all families visible) skip expansion — shared infrastructure
  // nodes (rules, imphash) are connected to multiple families, so expanding would cause
  // N overlapping fills that compound into an opaque dark rectangle.
  const expandToNeighbours = activeFamilyFilters.size > 0;

  ctx.save();
  for (const family of familiesToHull) {
    // Seed: all nodes directly tagged with this family
    const familyIds = new Set(nodes.filter(n => n.family === family).map(n => n.id));
    const hullIds = new Set(familyIds);
    if (expandToNeighbours) {
      links.forEach(l => {
        const srcId = typeof l.source === 'object' ? l.source.id : l.source;
        const tgtId = typeof l.target === 'object' ? l.target.id : l.target;
        if (familyIds.has(srcId)) hullIds.add(tgtId);
        if (familyIds.has(tgtId)) hullIds.add(srcId);
      });
    }
    const pts = [...hullIds]
      .map(id => nodeById[id])
      .filter(n => n && n.x != null)
      .map(n => ({ x: n.x, y: n.y }));
    if (!pts.length) continue;
    const color = familyColorMap[family] || 'hsl(200,60%,60%)';
    let hull;
    if (pts.length === 1) {
      hull = [{x:pts[0].x-pad,y:pts[0].y},{x:pts[0].x+pad,y:pts[0].y-pad},{x:pts[0].x+pad,y:pts[0].y+pad}];
    } else if (pts.length === 2) {
      const mx=(pts[0].x+pts[1].x)/2, my=(pts[0].y+pts[1].y)/2;
      const dx=pts[1].x-pts[0].x, dy=pts[1].y-pts[0].y;
      const len=Math.sqrt(dx*dx+dy*dy)||1;
      hull=[{x:pts[0].x,y:pts[0].y},{x:mx-dy/len*pad,y:my+dx/len*pad},{x:pts[1].x,y:pts[1].y},{x:mx+dy/len*pad,y:my-dx/len*pad}];
    } else {
      hull = inflateHull(convexHull(pts), pad);
    }
    drawRoundedHull(ctx, hull);
    // Use globalAlpha instead of rgba parsing — works with any CSS color format (hsl, hex, etc.)
    ctx.globalAlpha = 0.07; ctx.fillStyle = color; ctx.fill();
    ctx.globalAlpha = 0.5;
    ctx.strokeStyle = color; ctx.lineWidth = 1.5/globalScale;
    ctx.setLineDash([4/globalScale,3/globalScale]); ctx.stroke(); ctx.setLineDash([]);
    // Label at the topmost hull point
    const top = hull.reduce((a, b) => b.y < a.y ? b : a);
    const fontSize = 11 / globalScale;
    ctx.globalAlpha = 0.9;
    ctx.font = `600 ${fontSize}px 'Inter', sans-serif`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'bottom';
    ctx.fillStyle = color;
    ctx.fillText(family, top.x, top.y - 14 / globalScale);
  }
  ctx.restore(); // restores globalAlpha to 1 along with all other saved state
}

// ── UMAP cluster view ─────────────────────────────────────────────────────────
const UMAP_UNKNOWN_PALETTE = ['#475569','#52525b','#57534e','#4b5563','#44403c','#404040'];
function umapUnknownColor(cid) {
  return UMAP_UNKNOWN_PALETTE[Math.abs(cid) % UMAP_UNKNOWN_PALETTE.length];
}

let umapShowLabels = false;
let umapHighlightCluster = null; // number or null
let umapViewScale = 1;
let umapViewOffX = 0; // canvas-space offset applied after scale
let umapViewOffY = 0;

async function loadAndRenderUmap() {
  if (!umapData) {
    try {
      const res = await fetch('/api/projections');
      umapData = await res.json();
    } catch (e) {
      umapData = [];
    }
  }
  if (!umapData.length) {
    const canvas = document.getElementById('umap-canvas');
    canvas.width = canvas.offsetWidth || 800; canvas.height = canvas.offsetHeight || 600;
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#5a6070'; ctx.font = '14px monospace'; ctx.textAlign = 'center';
    ctx.fillText('No projections — run: cairn project', canvas.width / 2, canvas.height / 2);
    return;
  }
  renderUmap();
}

function renderUmap() {
  const canvas = document.getElementById('umap-canvas');
  if (!canvas || canvas.style.display === 'none') return;
  canvas.width = canvas.offsetWidth || 800;
  canvas.height = canvas.offsetHeight || 600;
  const ctx = canvas.getContext('2d');
  const W = canvas.width, H = canvas.height;
  ctx.clearRect(0, 0, W, H);

  const pad = 48;
  // Base projection (no view transform) — used for hit testing
  const toCBase = (x, y) => ({
    cx: pad + (x + 1) / 2 * (W - 2 * pad),
    cy: pad + (1 - (y + 1) / 2) * (H - 2 * pad),
  });
  // Apply view transform for drawing
  ctx.save();
  ctx.translate(umapViewOffX, umapViewOffY);
  ctx.scale(umapViewScale, umapViewScale);
  const toC = (x, y) => toCBase(x, y);

  // Group by cluster_id
  const clusters = {};
  for (const pt of umapData) {
    const cid = pt.cluster_id != null ? pt.cluster_id : -1;
    (clusters[cid] = clusters[cid] || []).push(pt);
  }

  // Draw cluster hulls (skip noise cluster -1)
  for (const [cidStr, pts] of Object.entries(clusters)) {
    const cid = +cidStr;
    if (cid === -1) continue;
    const family = (pts.find(p => p.family) || {}).family;
    let color;
    if (family) {
      if (!familyColorMap[family]) familyColorMap[family] = familyColorFromName(family);
      color = familyColorMap[family];
    } else {
      color = umapUnknownColor(cid);
    }
    const cpts = pts.map(p => { const c = toC(p.x, p.y); return { x: c.cx, y: c.cy }; });
    if (cpts.length < 2) continue;
    let hull;
    if (cpts.length === 2) {
      const mx = (cpts[0].x + cpts[1].x) / 2, my = (cpts[0].y + cpts[1].y) / 2;
      hull = [{ x: cpts[0].x, y: cpts[0].y }, { x: mx, y: my - 12 }, { x: cpts[1].x, y: cpts[1].y }, { x: mx, y: my + 12 }];
    } else {
      hull = inflateHull(convexHull(cpts), 14);
    }
    drawRoundedHull(ctx, hull);
    const r = parseInt(color.slice(1, 3), 16), gg = parseInt(color.slice(3, 5), 16), b = parseInt(color.slice(5, 7), 16);
    ctx.fillStyle = `rgba(${r},${gg},${b},${family ? 0.10 : 0.04})`; ctx.fill();
    ctx.strokeStyle = `rgba(${r},${gg},${b},${family ? 0.55 : 0.20})`;
    ctx.lineWidth = family ? 1.5 : 0.75;
    ctx.setLineDash(family ? [4, 3] : [2, 5]); ctx.stroke(); ctx.setLineDash([]);
    if (family) {
      const cx = cpts.reduce((s, p) => s + p.x, 0) / cpts.length;
      const cy = cpts.reduce((s, p) => s + p.y, 0) / cpts.length - 14;
      ctx.fillStyle = color; ctx.font = 'bold 11px monospace'; ctx.textAlign = 'center';
      ctx.fillText(family, cx, cy);
    }
  }

  // Draw dots and build hit-test list
  umapRenderedPts = [];
  const hasHighlight = umapHighlightCluster !== null;
  for (const pt of umapData) {
    const { cx, cy } = toC(pt.x, pt.y);
    const cid = pt.cluster_id != null ? pt.cluster_id : -1;
    const isHighlit = hasHighlight && cid === umapHighlightCluster;
    let color;
    if (pt.family) {
      color = familyColorMap[pt.family] || '#4f8ef7';
    } else if (cid === -1) {
      color = '#2a2f42';
    } else {
      color = umapUnknownColor(cid);
    }
    const alpha = hasHighlight && !isHighlit ? 0.18 : 1;
    const r = parseInt(color.slice(1,3),16), gg = parseInt(color.slice(3,5),16), b = parseInt(color.slice(5,7),16);
    ctx.beginPath(); ctx.arc(cx, cy, isHighlit ? 5 : 4, 0, 2 * Math.PI);
    ctx.fillStyle = `rgba(${r},${gg},${b},${alpha})`; ctx.fill();
    umapRenderedPts.push({ cx, cy, sha256: pt.sha256, family: pt.family, cluster_id: cid });
  }

  // Draw cluster ID labels
  if (umapShowLabels || hasHighlight) {
    const clusters2 = {};
    for (const p of umapRenderedPts) {
      if (p.cluster_id === -1) continue;
      if (hasHighlight && p.cluster_id !== umapHighlightCluster) continue;
      (clusters2[p.cluster_id] = clusters2[p.cluster_id] || []).push(p);
    }
    for (const [cidStr, pts] of Object.entries(clusters2)) {
      const cid = +cidStr;
      const cx = pts.reduce((s,p) => s+p.cx, 0) / pts.length;
      const cy = pts.reduce((s,p) => s+p.cy, 0) / pts.length;
      const color = (pts[0].family && familyColorMap[pts[0].family]) || umapUnknownColor(cid);
      ctx.font = hasHighlight && cid === umapHighlightCluster ? 'bold 13px monospace' : '10px monospace';
      ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
      ctx.fillStyle = hasHighlight && cid === umapHighlightCluster ? '#ffffff' : `${color}cc`;
      ctx.fillText(String(cid), cx, cy);
    }
  }

  // Draw selection ring on top
  if (umapSelectedSha) {
    const sel = umapRenderedPts.find(p => p.sha256 === umapSelectedSha);
    if (sel) {
      ctx.beginPath(); ctx.arc(sel.cx, sel.cy, 8, 0, 2 * Math.PI);
      ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.5; ctx.stroke();
      ctx.beginPath(); ctx.arc(sel.cx, sel.cy, 9.5, 0, 2 * Math.PI);
      ctx.strokeStyle = 'rgba(255,255,255,0.3)'; ctx.lineWidth = 1; ctx.stroke();
    }
  }

  // Draw highlight cluster bounding box
  if (hasHighlight) {
    const hpts = umapRenderedPts.filter(p => p.cluster_id === umapHighlightCluster);
    if (hpts.length) {
      const minX = Math.min(...hpts.map(p=>p.cx)) - 18;
      const maxX = Math.max(...hpts.map(p=>p.cx)) + 18;
      const minY = Math.min(...hpts.map(p=>p.cy)) - 18;
      const maxY = Math.max(...hpts.map(p=>p.cy)) + 18;
      ctx.strokeStyle = 'rgba(255,255,255,0.55)'; ctx.lineWidth = 1.5 / umapViewScale;
      ctx.setLineDash([5/umapViewScale, 4/umapViewScale]);
      ctx.strokeRect(minX, minY, maxX-minX, maxY-minY);
      ctx.setLineDash([]);
    }
  }

  ctx.restore();
}

// ── Highlight / selection ─────────────────────────────────────────────────────
function onNodeClick(node) {
  selectedNode = node;
  highlightNodes.clear();
  highlightLinks.clear();
  highlightNodes.add(node.id);
  const g = currentGraph();
  if (g) {
    (g.graphData().links || []).forEach(l => {
      const sid = typeof l.source === 'object' ? l.source.id : l.source;
      const tid = typeof l.target === 'object' ? l.target.id : l.target;
      if (sid === node.id || tid === node.id) {
        highlightLinks.add(l);
        highlightNodes.add(sid);
        highlightNodes.add(tid);
      }
    });
    refreshGraphAccessors();
  }
  document.getElementById('btn-focus').style.display = 'block';
  if (focusMode) { focusNodeId = node.id; applyFilter(); }
  renderDetail(node);
  centerOnNode(node);
}

function clearHighlight() {
  highlightNodes.clear();
  highlightLinks.clear();
  selectedNode = null;
  refreshGraphAccessors();
  renderDetailPlaceholder();
  document.getElementById('btn-focus').style.display = 'none';
  focusMode = false; focusNodeId = null;
}

function currentGraph() { return is3d ? graph3d : graph2d; }

// ── Stable graphData: freeze positions during filter-driven updates ───────────
// Calling g.graphData() reheats the simulation to alpha=1, scattering nodes.
// For filter-only changes every node already has a settled position — freeze it.
function stableGraphData(g, data, { zoom = false } = {}) {
  g.cooldownTicks(0);   // simulation stops after 0 ticks: positions preserved
  g.graphData(data);
  requestAnimationFrame(() => {
    g.cooldownTicks(Infinity); // restore for Reheat btn
    if (zoom) g.zoomToFit(400, 40);
    if (is3d) compute3dFamilyCentroids();
  });
}

// ── Filter / search ───────────────────────────────────────────────────────────
function filteredData() {
  let nodes = gData.nodes.filter(n => {
    if (!activeTypes.has(n.type)) return false;
    if (n.type === 'submitter' && submitterMaxCount !== Infinity &&
        (n.corpus_sample_count || 1) > submitterMaxCount) return false;
    return true;
  });
  if (t3OnlyMode) {
    nodes = nodes.filter(n => n.type !== 'sample' || n._hasT3);
    // Drop non-sample nodes that are only connected to the removed samples
    const t3SampleIds = new Set(nodes.filter(n => n.type === 'sample').map(n => n.id));
    const connectedIds = new Set(t3SampleIds);
    for (const l of gData.links) {
      const sid = typeof l.source === 'object' ? l.source.id : l.source;
      const tid = typeof l.target === 'object' ? l.target.id : l.target;
      if (t3SampleIds.has(sid)) connectedIds.add(tid);
      if (t3SampleIds.has(tid)) connectedIds.add(sid);
    }
    nodes = nodes.filter(n => connectedIds.has(n.id));
  }
  if (substrateMode) {
    // Keep only confirmed-family sample nodes + their 1-hop connected non-sample nodes.
    // This removes extraneous non-family executables without losing the structural context.
    const familySampleIds = new Set(
      nodes.filter(n => n.type === 'sample' && n.family).map(n => n.id)
    );
    const connectedIds = new Set(familySampleIds);
    for (const l of gData.links) {
      const sid = typeof l.source === 'object' ? l.source.id : l.source;
      const tid = typeof l.target === 'object' ? l.target.id : l.target;
      if (familySampleIds.has(sid)) connectedIds.add(tid);
      if (familySampleIds.has(tid)) connectedIds.add(sid);
    }
    nodes = nodes.filter(n => connectedIds.has(n.id));
  }
  if (focusMode && focusNodeId) {
    const inFocus = new Set([focusNodeId]);
    let frontier = new Set([focusNodeId]);
    for (let hop = 0; hop < 2; hop++) {
      const next = new Set();
      for (const l of gData.links) {
        const sid = typeof l.source === 'object' ? l.source.id : l.source;
        const tid = typeof l.target === 'object' ? l.target.id : l.target;
        if (frontier.has(sid) && !inFocus.has(tid)) { inFocus.add(tid); next.add(tid); }
        if (frontier.has(tid) && !inFocus.has(sid)) { inFocus.add(sid); next.add(sid); }
      }
      frontier = next;
    }
    nodes = nodes.filter(n => inFocus.has(n.id));
  }
  const nodeIds = new Set(nodes.map(n => n.id));
  const links = gData.links.filter(l => {
    const sid = typeof l.source === 'object' ? l.source.id : l.source;
    const tid = typeof l.target === 'object' ? l.target.id : l.target;
    return nodeIds.has(sid) && nodeIds.has(tid);
  });
  return { nodes, links };
}

function applyFilter() {
  if (activeRuleFilter) {
    applyRuleFilter();
  } else if (activeProviderFilter) {
    applyProviderFilter();
  } else if (activeFamilyFilter) {
    applyFamilyFilter();
  } else {
    const filtered = filteredData();
    const g = currentGraph();
    if (g) { stableGraphData(g, filtered); updateNodeCount(filtered); }
  }
}

// ── Family pills ──────────────────────────────────────────────────────────────
function renderFamilyPills() {
  const wrap = document.getElementById('family-pills');
  wrap.innerHTML = '';

  const allPill = document.createElement('div');
  allPill.className = 'fpill fpill-all active';
  allPill.textContent = 'ALL';
  allPill.addEventListener('click', () => setFamilyFilter(null));
  wrap.appendChild(allPill);

  for (const [fam, color] of Object.entries(familyColorMap).sort(([a], [b]) => a.localeCompare(b))) {
    const p = document.createElement('div');
    p.className = 'fpill inactive';
    p.textContent = fam;
    p.style.borderColor = color;
    p.style.color = color;
    p.dataset.family = fam;
    p.addEventListener('click', e => setFamilyFilter(fam, e.ctrlKey || e.metaKey));
    wrap.appendChild(p);
  }
}

function setFamilyFilter(family, multi = false) {
  activeRuleFilter = null;
  activeProviderFilter = null;
  _clearRuleItemActive();
  _clearProviderItemActive();

  if (!family) {
    // ALL clicked — clear everything
    activeFamilyFilters.clear();
    activeFamilyFilter = null;
  } else if (multi) {
    // Ctrl+click — toggle this family in/out of the set
    if (activeFamilyFilters.has(family)) {
      activeFamilyFilters.delete(family);
      if (activeFamilyFilter === family)
        activeFamilyFilter = activeFamilyFilters.size ? [...activeFamilyFilters].at(-1) : null;
    } else {
      activeFamilyFilters.add(family);
      activeFamilyFilter = family;
    }
  } else {
    // Plain click — replace selection with just this family (toggle off if already sole)
    if (activeFamilyFilters.size === 1 && activeFamilyFilters.has(family)) {
      activeFamilyFilters.clear();
      activeFamilyFilter = null;
    } else {
      activeFamilyFilters.clear();
      activeFamilyFilters.add(family);
      activeFamilyFilter = family;
    }
  }

  const anyActive = activeFamilyFilters.size > 0;
  document.querySelectorAll('.fpill').forEach(p => {
    if (p.classList.contains('fpill-all')) {
      p.classList.toggle('active', !anyActive);
      p.classList.toggle('inactive', anyActive);
    } else {
      const active = activeFamilyFilters.has(p.dataset.family);
      p.classList.toggle('active', active);
      p.classList.toggle('inactive', !active);
    }
  });

  if (activeFamilyFilter) showFamilyReport(activeFamilyFilter);
  else hideFamilyReport();

  applyFamilyFilter();
}

function showFamilyReport(family) {
  const panel = document.getElementById('family-report-panel');
  const title = document.getElementById('family-report-title');
  const body  = document.getElementById('family-report-body');
  title.textContent = family;
  body.innerHTML = '<div style="color:var(--text-dim);padding:20px 0">Loading…</div>';
  panel.classList.add('open');
  reportPanelOpen = true;
  document.getElementById('graph-wrap').classList.add('report-open');
  fetch('/api/family/' + encodeURIComponent(family))
    .then(r => r.json())
    .then(d => {
      if (d.exists && d.markdown) {
        const tierBadge = d.tier && d.tier !== 'published'
          ? `<div style="background:var(--surface2);border:1px solid var(--border);border-radius:3px;padding:4px 8px;margin-bottom:10px;font-size:10px;color:var(--warn);letter-spacing:.05em">${d.tier.toUpperCase()} REPORT — not yet published</div>`
          : '';
        body.innerHTML = tierBadge + marked.parse(d.markdown);
      } else {
        body.innerHTML = '<div style="color:var(--text-dim);padding:20px 0">No report available for ' + esc(family) + '</div>';
      }
    })
    .catch(() => {
      body.innerHTML = '<div style="color:var(--danger);padding:20px 0">Failed to load report</div>';
    });
}

function hideFamilyReport() {
  document.getElementById('family-report-panel').classList.remove('open');
  reportPanelOpen = false;
  document.getElementById('graph-wrap').classList.remove('report-open');
}

function applyFamilyFilter() {
  const base = filteredData();
  if (!activeFamilyFilters.size) {
    const g = currentGraph();
    if (g) { stableGraphData(g, base); updateNodeCount(base); }
    return;
  }

  const baseNodeIds = new Set(base.nodes.map(n => n.id));
  const seedIds = new Set(
    base.nodes.filter(n => activeFamilyFilters.has(n.family)).map(n => n.id)
  );

  const visited = new Set(seedIds);
  let frontier = [...seedIds];
  for (let hop = 0; hop < 2; hop++) {
    const next = [];
    for (const link of base.links) {
      const sid = typeof link.source === 'object' ? link.source.id : link.source;
      const tid = typeof link.target === 'object' ? link.target.id : link.target;
      if (frontier.includes(sid) && !visited.has(tid) && baseNodeIds.has(tid)) {
        visited.add(tid); next.push(tid);
      }
      if (frontier.includes(tid) && !visited.has(sid) && baseNodeIds.has(sid)) {
        visited.add(sid); next.push(sid);
      }
    }
    frontier = next;
  }

  const subNodes = base.nodes.filter(n => visited.has(n.id));
  const subLinks = base.links.filter(l => {
    const sid = typeof l.source === 'object' ? l.source.id : l.source;
    const tid = typeof l.target === 'object' ? l.target.id : l.target;
    return visited.has(sid) && visited.has(tid);
  });
  const sub = { nodes: subNodes, links: subLinks };
  const g = currentGraph();
  if (g) { stableGraphData(g, sub, { zoom: true }); updateNodeCount(sub); }
}

// ── Rule filter ───────────────────────────────────────────────────────────────
function setRuleFilter(name) {
  if (activeRuleFilter === name) name = null;
  activeRuleFilter = name;
  activeFamilyFilter = null;
  activeFamilyFilters.clear();
  activeProviderFilter = null;
  _clearProviderItemActive();
  _resetFamilyPills();

  document.querySelectorAll('.rule-item').forEach(el => {
    el.classList.toggle('rule-active', el.dataset.name === name);
  });

  applyFilter();
}

function applyRuleFilter() {
  const base = filteredData();
  const ruleNodeId = 'rule:' + activeRuleFilter;
  const hitSet = ruleHitSamples[ruleNodeId] || new Set();
  const baseNodeIds = new Set(base.nodes.map(n => n.id));

  // Rule node + its samples + 1-hop neighbors of those samples
  const visited = new Set();
  if (baseNodeIds.has(ruleNodeId)) visited.add(ruleNodeId);
  for (const s of hitSet) if (baseNodeIds.has(s)) visited.add(s);

  for (const link of base.links) {
    const sid = typeof link.source === 'object' ? link.source.id : link.source;
    const tid = typeof link.target === 'object' ? link.target.id : link.target;
    if (hitSet.has(sid) && baseNodeIds.has(tid)) visited.add(tid);
    if (hitSet.has(tid) && baseNodeIds.has(sid)) visited.add(sid);
  }

  const subNodes = base.nodes.filter(n => visited.has(n.id));
  const subLinks = base.links.filter(l => {
    const sid = typeof l.source === 'object' ? l.source.id : l.source;
    const tid = typeof l.target === 'object' ? l.target.id : l.target;
    return visited.has(sid) && visited.has(tid);
  });
  const g = currentGraph();
  if (g) { stableGraphData(g, { nodes: subNodes, links: subLinks }, { zoom: true }); updateNodeCount({ nodes: subNodes, links: subLinks }); }
}

// ── Provider filter ───────────────────────────────────────────────────────────
function setProviderFilter(provId) {
  if (activeProviderFilter === provId) provId = null;
  activeProviderFilter = provId;
  activeFamilyFilter = null;
  activeFamilyFilters.clear();
  activeRuleFilter = null;
  _clearRuleItemActive();
  _resetFamilyPills();

  document.querySelectorAll('.provider-item').forEach(el => {
    el.classList.toggle('prov-active', el.dataset.provId === provId);
  });

  applyFilter();
}

function applyProviderFilter() {
  const base = filteredData();
  const provNodeId = activeProviderFilter;
  const hitSet = providerSamples[provNodeId] || new Set();
  const baseNodeIds = new Set(base.nodes.map(n => n.id));

  const visited = new Set();
  if (baseNodeIds.has(provNodeId)) visited.add(provNodeId);
  for (const s of hitSet) if (baseNodeIds.has(s)) visited.add(s);

  for (const link of base.links) {
    const sid = typeof link.source === 'object' ? link.source.id : link.source;
    const tid = typeof link.target === 'object' ? link.target.id : link.target;
    if (hitSet.has(sid) && baseNodeIds.has(tid)) visited.add(tid);
    if (hitSet.has(tid) && baseNodeIds.has(sid)) visited.add(sid);
  }

  const subNodes = base.nodes.filter(n => visited.has(n.id));
  const subLinks = base.links.filter(l => {
    const sid = typeof l.source === 'object' ? l.source.id : l.source;
    const tid = typeof l.target === 'object' ? l.target.id : l.target;
    return visited.has(sid) && visited.has(tid);
  });
  const g = currentGraph();
  if (g) { stableGraphData(g, { nodes: subNodes, links: subLinks }, { zoom: true }); updateNodeCount({ nodes: subNodes, links: subLinks }); }
}

// ── Helper: clear active states ───────────────────────────────────────────────
function _clearRuleItemActive() {
  document.querySelectorAll('.rule-item').forEach(el => el.classList.remove('rule-active'));
}
function _clearProviderItemActive() {
  document.querySelectorAll('.provider-item').forEach(el => el.classList.remove('prov-active'));
}
function _resetFamilyPills() {
  document.querySelectorAll('.fpill').forEach(p => {
    p.classList.toggle('active', p.classList.contains('fpill-all'));
    p.classList.toggle('inactive', !p.classList.contains('fpill-all'));
  });
}

// ── Controls ──────────────────────────────────────────────────────────────────
document.querySelectorAll('.tog').forEach(el => {
  el.addEventListener('click', () => {
    const t = el.dataset.type;
    if (activeTypes.has(t)) { activeTypes.delete(t); el.classList.replace('active','inactive'); }
    else                    { activeTypes.add(t);    el.classList.replace('inactive','active'); }
    applyFilter();
  });
});

document.getElementById('submitter-max').addEventListener('input', e => {
  const val = parseInt(e.target.value, 10);
  submitterMaxCount = isNaN(val) || val < 1 ? Infinity : val;
  applyFilter();
});

function clearActiveFilters() {
  activeFamilyFilter = null;
  activeFamilyFilters.clear();
  activeRuleFilter = null;
  activeProviderFilter = null;
  t3OnlyMode = false;
  document.getElementById('btn-t3').classList.remove('active');
  substrateMode = false;
  document.getElementById('btn-substrate').classList.remove('active');
  focusMode = false; focusNodeId = null;
  document.getElementById('btn-focus').classList.remove('active');
  document.getElementById('btn-focus').style.display = 'none';
  _clearRuleItemActive();
  _clearProviderItemActive();
  _resetFamilyPills();
  hideFamilyReport();
  clearHighlight();
  applyFilter();
}

document.getElementById('btn-clear-filters').addEventListener('click', () => {
  clearActiveFilters();
  showToast('Filters cleared', false);
});

document.getElementById('btn-reset').addEventListener('click', () => {
  clearActiveFilters();
  const g = currentGraph(); if (g) g.zoomToFit(400);
});

document.getElementById('btn-t3').addEventListener('click', () => {
  t3OnlyMode = !t3OnlyMode;
  document.getElementById('btn-t3').classList.toggle('active', t3OnlyMode);
  applyFilter();
});

document.getElementById('btn-substrate').addEventListener('click', () => {
  substrateMode = !substrateMode;
  document.getElementById('btn-substrate').classList.toggle('active', substrateMode);
  applyFilter();
});

function toggleSidebar() {
  document.getElementById('layout').classList.toggle('sidebar-hidden');
  // Fire resize after the CSS transition finishes so the canvas fills the new width
  setTimeout(() => window.dispatchEvent(new Event('resize')), 260);
}
document.getElementById('btn-sidebar-hide').addEventListener('click', toggleSidebar);
document.getElementById('btn-collapse').addEventListener('click', toggleSidebar);

document.getElementById('btn-reheat').addEventListener('click', () => {
  const g = currentGraph(); if (g && g.d3ReheatSimulation) g.d3ReheatSimulation();
});

document.getElementById('btn-flat').addEventListener('click', () => {
  flatMode = !flatMode;
  document.getElementById('btn-flat').classList.toggle('active', flatMode);
  applyForceLayout();
});

document.getElementById('btn-hull').addEventListener('click', () => {
  hullVisible = !hullVisible;
  document.getElementById('btn-hull').classList.toggle('active', hullVisible);
});

document.getElementById('btn-umap').addEventListener('click', () => {
  isUmapMode = !isUmapMode;
  document.getElementById('btn-umap').classList.toggle('active', isUmapMode);
  const graphCanvas = document.getElementById('graph-canvas');
  const graph3dEl = document.getElementById('graph-3d');
  const umapCanvas = document.getElementById('umap-canvas');
  const umapControls = document.getElementById('umap-controls');
  const legendEl = document.getElementById('graph-legend');
  if (isUmapMode) {
    graphCanvas.style.display = 'none';
    graph3dEl.style.display = 'none';
    legendEl.style.display = 'none';
    umapCanvas.style.display = '';
    umapCanvas.style.height = 'calc(100% - 34px)';
    umapControls.classList.add('umap-visible');
    loadAndRenderUmap();
  } else {
    umapCanvas.style.display = 'none';
    umapCanvas.style.height = '100%';
    umapControls.classList.remove('umap-visible');
    legendEl.style.display = '';
    umapHighlightCluster = null;
    umapViewScale = 1; umapViewOffX = 0; umapViewOffY = 0;
    document.getElementById('umap-cluster-input').value = '';
    if (is3d) graph3dEl.style.display = 'block';
    else graphCanvas.style.display = '';
  }
});

document.getElementById('umap-cluster-input').addEventListener('input', e => {
  const val = e.target.value.trim();
  if (val === '') {
    umapHighlightCluster = null;
    umapViewScale = 1; umapViewOffX = 0; umapViewOffY = 0;
    renderUmap();
    return;
  }
  const n = parseInt(val, 10);
  umapHighlightCluster = isNaN(n) ? null : n;
  renderUmap(); // render first pass to populate umapRenderedPts
  if (umapHighlightCluster !== null && umapRenderedPts.length) {
    const hpts = umapRenderedPts.filter(p => p.cluster_id === umapHighlightCluster);
    if (hpts.length) {
      const canvas = document.getElementById('umap-canvas');
      const W = canvas.offsetWidth, H = canvas.offsetHeight;
      const bx0 = Math.min(...hpts.map(p=>p.cx)), bx1 = Math.max(...hpts.map(p=>p.cx));
      const by0 = Math.min(...hpts.map(p=>p.cy)), by1 = Math.max(...hpts.map(p=>p.cy));
      const bw = bx1 - bx0 + 80, bh = by1 - by0 + 80;
      const scale = Math.min(5, Math.max(1.2, Math.min(W / bw, H / bh)));
      const clusterCx = (bx0 + bx1) / 2, clusterCy = (by0 + by1) / 2;
      umapViewScale = scale;
      umapViewOffX = W / 2 - clusterCx * scale;
      umapViewOffY = H / 2 - clusterCy * scale;
      renderUmap();
    }
  }
});

document.getElementById('umap-labels-btn').addEventListener('click', () => {
  umapShowLabels = !umapShowLabels;
  document.getElementById('umap-labels-btn').classList.toggle('active', umapShowLabels);
  renderUmap();
});

function umapClientToCanvas(clientX, clientY) {
  const rect = document.getElementById('umap-canvas').getBoundingClientRect();
  // Inverse of: ctx.translate(offX, offY); ctx.scale(s, s)
  return {
    mx: (clientX - rect.left - umapViewOffX) / umapViewScale,
    my: (clientY - rect.top  - umapViewOffY) / umapViewScale,
  };
}

document.getElementById('umap-canvas').addEventListener('mousemove', e => {
  if (!isUmapMode || umapDragging) return;
  const { mx, my } = umapClientToCanvas(e.clientX, e.clientY);
  const hit = umapRenderedPts.find(p => Math.hypot(p.cx - mx, p.cy - my) < 8);
  const tip = document.getElementById('umap-tooltip');
  if (hit) {
    tip.style.display = 'block';
    tip.style.left = (e.clientX + 14) + 'px'; tip.style.top = (e.clientY - 10) + 'px';
    const famStr = hit.family ? ` [${hit.family}]` : '';
    tip.textContent = `${hit.sha256.slice(0, 16)}…${famStr}  cluster:${hit.cluster_id}`;
  } else {
    tip.style.display = 'none';
  }
});

document.getElementById('umap-canvas').addEventListener('click', e => {
  if (!isUmapMode) return;
  const { mx, my } = umapClientToCanvas(e.clientX, e.clientY);
  const hit = umapRenderedPts.find(p => Math.hypot(p.cx - mx, p.cy - my) < 10);
  if (!hit) return;
  // Synthesise a minimal node object and drive the existing detail panel
  const node = {
    type: 'sample',
    id: `sample:${hit.sha256}`,
    sha256: hit.sha256,
    family: hit.family,
    cluster_id: hit.cluster_id,
  };
  renderDetail(node);
  // Highlight selected dot — re-render with selection marker
  umapSelectedSha = hit.sha256;
  renderUmap();
});

document.getElementById('umap-canvas').addEventListener('mouseleave', () => {
  document.getElementById('umap-tooltip').style.display = 'none';
});

// ── Scroll-to-zoom (cursor-anchored) ─────────────────────────────────────────
document.getElementById('umap-canvas').addEventListener('wheel', e => {
  if (!isUmapMode) return;
  e.preventDefault();
  const rect = document.getElementById('umap-canvas').getBoundingClientRect();
  const px = e.clientX - rect.left;
  const py = e.clientY - rect.top;
  // Point in data-space before scale change
  const wx = (px - umapViewOffX) / umapViewScale;
  const wy = (py - umapViewOffY) / umapViewScale;
  const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15;
  umapViewScale = Math.max(0.3, Math.min(20, umapViewScale * factor));
  // Re-anchor so the cursor stays over the same data point
  umapViewOffX = px - wx * umapViewScale;
  umapViewOffY = py - wy * umapViewScale;
  renderUmap();
}, { passive: false });

// ── Drag-to-pan ───────────────────────────────────────────────────────────────
let umapDragging = false;
let umapDragStartX = 0, umapDragStartY = 0;
let umapDragOffX = 0, umapDragOffY = 0;

document.getElementById('umap-canvas').addEventListener('mousedown', e => {
  if (!isUmapMode) return;
  umapDragging = true;
  umapDragStartX = e.clientX;
  umapDragStartY = e.clientY;
  umapDragOffX = umapViewOffX;
  umapDragOffY = umapViewOffY;
  document.getElementById('umap-canvas').style.cursor = 'grabbing';
});

document.addEventListener('mousemove', e => {
  if (!umapDragging) return;
  umapViewOffX = umapDragOffX + (e.clientX - umapDragStartX);
  umapViewOffY = umapDragOffY + (e.clientY - umapDragStartY);
  renderUmap();
});

document.addEventListener('mouseup', () => {
  if (!umapDragging) return;
  umapDragging = false;
  document.getElementById('umap-canvas').style.cursor = '';
});

window.addEventListener('resize', () => {
  if (isUmapMode) {
    // Reset view on resize — cluster positions will shift with canvas size
    umapViewScale = 1; umapViewOffX = 0; umapViewOffY = 0;
    renderUmap();
  }
});

document.getElementById('btn-focus').addEventListener('click', () => {
  if (!selectedNode) return;
  focusMode = !focusMode;
  focusNodeId = focusMode ? selectedNode.id : null;
  document.getElementById('btn-focus').classList.toggle('active', focusMode);
  applyFilter();
});

document.getElementById('btn-table').addEventListener('click', () => {
  isTableMode = !isTableMode;
  document.getElementById('btn-table').classList.toggle('active', isTableMode);
  // Deactivate analytics mode if active
  if (isTableMode && isAnalyticsMode) {
    isAnalyticsMode = false;
    document.getElementById('btn-analytics').classList.remove('active');
    document.getElementById('analytics-wrap').style.display = 'none';
  }
  const canvasEl = document.getElementById('graph-canvas');
  const threeDEl = document.getElementById('graph-3d');
  const pillsEl  = document.getElementById('family-pills');
  const legendEl = document.getElementById('graph-legend');
  const toolbarEl = document.getElementById('toolbar');
  const corpusEl = document.getElementById('corpus-wrap');
  if (isTableMode) {
    canvasEl.style.display = 'none';
    threeDEl.style.display = 'none';
    pillsEl.style.display  = 'none';
    legendEl.style.display = 'none';
    toolbarEl.style.display = 'none';
    setDetailOpen(false);
    corpusEl.style.display = 'block';
    loadCorpusTable();
  } else {
    corpusEl.style.display  = 'none';
    pillsEl.style.display   = '';
    legendEl.style.display  = '';
    toolbarEl.style.display = '';
    if (is3d) threeDEl.style.display = 'block';
    else canvasEl.style.display = 'block';
    setDetailOpen(!!selectedNode);
    requestAnimationFrame(() => window.dispatchEvent(new Event('resize')));
  }
});

function loadCorpusTable() {
  const el = document.getElementById('corpus-wrap');
  if (samplesCache) { renderCorpusTable(samplesCache); return; }
  el.innerHTML = '<div style="color:var(--text-dim);padding:20px;font-size:12px">Loading…</div>';
  fetch('/api/samples').then(r => r.json()).then(data => {
    samplesCache = data;
    renderCorpusTable(data);
  }).catch(e => {
    el.innerHTML = `<div style="color:var(--danger);padding:20px;font-size:12px">Failed: ${e}</div>`;
  });
}

function renderCorpusTable(samples) {
  const el = document.getElementById('corpus-wrap');

  // ── Build top-N tag frequency map from all samples ──
  const tagFreq = {};
  samples.forEach(s => (s.tags||[]).forEach(t => { tagFreq[t] = (tagFreq[t]||0) + 1; }));
  const topTags = Object.entries(tagFreq).sort((a,b)=>b[1]-a[1]).slice(0,40).map(([t])=>t);

  // ── Collect unique rule names from all samples ──
  const ruleFreq = {};
  samples.forEach(s => (s.rule_names||[]).forEach(r => { ruleFreq[r] = (ruleFreq[r]||0) + 1; }));
  const allRules = Object.entries(ruleFreq).sort((a,b)=>{
    const tierA = a[0].startsWith('T3')?0:a[0].startsWith('T2')?1:2;
    const tierB = b[0].startsWith('T3')?0:b[0].startsWith('T2')?1:2;
    return tierA !== tierB ? tierA - tierB : b[1] - a[1];
  }).map(([r])=>r);

  // ── Filter state ──
  const filterState = { query: '', detMin: 0, rules: new Set(), tags: new Set(), pageSize: 100, page: 0 };

  el.innerHTML = `
  <div class="filter-panel">
    <div class="filter-panel-row">
      <div class="filter-dropdown-wrap" id="rules-dd-wrap">
        <button class="det-btn" id="rules-dd-btn" onclick="toggleCorpusDropdown('rules-dd')">Rules ▾</button>
        <div class="filter-dropdown" id="rules-dd" style="display:none"></div>
      </div>
      <div class="filter-dropdown-wrap" id="tags-dd-wrap">
        <button class="det-btn" id="tags-dd-btn" onclick="toggleCorpusDropdown('tags-dd')">Tags ▾</button>
        <div class="filter-dropdown" id="tags-dd" style="display:none"></div>
      </div>
      <span style="margin-left:8px;font-size:11px;color:var(--text-dim);letter-spacing:.06em">Det:</span>
      ${[0,5,10,25,50].map(n=>`<button class="det-btn${n===0?' active':''}" data-det="${n}" onclick="setCorpusDetFilter(${n})">${n===0?'Any':'&gt;'+n}</button>`).join('')}
      <span style="margin-left:12px;font-size:11px;color:var(--text-dim);letter-spacing:.06em">Rows:</span>
      ${[50,100,250,500].map(n=>`<button class="det-btn ps-btn${n===100?' active':''}" data-ps="${n}" onclick="setCorpusPageSize(${n})">${n}</button>`).join('')}
    </div>
    <div class="filter-panel-row">
      <div id="corpus-q-wrap">
        <div id="corpus-q-hl" aria-hidden="true"></div>
        <input id="corpus-q-main" type="text" placeholder="🔍  rule:…  tag:…  det:>…  family:…" autocomplete="off" spellcheck="false">
        <div id="corpus-q-ac"></div>
      </div>
    </div>
    <div class="filter-panel-row" id="chip-row" style="flex-wrap:wrap;gap:4px"></div>
  </div>
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
    <span style="color:var(--text-dim);font-size:12px" id="corpus-count">${samples.length} samples</span>
  </div>
  <table style="width:100%;border-collapse:collapse;font-size:12px">
    <thead>
      <tr style="border-bottom:2px solid var(--border)">
        <th class="ch" data-col="sha256"    style="text-align:left;padding:5px 8px;color:var(--text-dim);font-weight:normal;white-space:nowrap;cursor:pointer">SHA256</th>
        <th class="ch" data-col="name"      style="text-align:left;padding:5px 8px;color:var(--text-dim);font-weight:normal;cursor:pointer">Name</th>
        <th class="ch" data-col="first_seen"style="text-align:left;padding:5px 8px;color:var(--text-dim);font-weight:normal;white-space:nowrap;cursor:pointer">First Seen</th>
        <th class="ch" data-col="detections"style="text-align:right;padding:5px 8px;color:var(--text-dim);font-weight:normal;white-space:nowrap;cursor:pointer">Det</th>
        <th class="ch" data-col="family"    style="text-align:left;padding:5px 8px;color:var(--text-dim);font-weight:normal;cursor:pointer">T3 Family</th>
        <th style="text-align:left;padding:5px 8px;color:var(--text-dim);font-weight:normal">Rules</th>
        <th style="text-align:left;padding:5px 8px;color:var(--text-dim);font-weight:normal">Tags</th>
      </tr>
    </thead>
    <tbody id="corpus-tbody"></tbody>
  </table>
  <div id="corpus-pagination" style="display:flex;align-items:center;gap:10px;padding:14px 0;justify-content:center"></div>`;

  let sortCol = 'detections', sortDir = -1;

  // Populate Rules dropdown
  const rulesDd = document.getElementById('rules-dd');
  const ruleGroups = { T3: [], T2: [], T1: [] };
  allRules.forEach(r => {
    if (r.startsWith('T3-')) ruleGroups.T3.push(r);
    else if (r.startsWith('T2-')) ruleGroups.T2.push(r);
    else ruleGroups.T1.push(r);
  });
  let rulesDdHtml = `<div class="dd-top-row"><span>Rules</span><span class="dd-clear-link" onclick="clearCorpusRules()">Clear</span></div>`;
  ['T3','T2','T1'].forEach(tier => {
    if (!ruleGroups[tier].length) return;
    rulesDdHtml += `<div class="dd-group-header">${tier}</div>`;
    ruleGroups[tier].forEach(r => {
      const short = r.replace(/^T[123]-/,'');
      const cnt = ruleFreq[r] || 0;
      rulesDdHtml += `<label class="dd-item">
        <input type="checkbox" id="rcb-${esc(r)}" onchange="toggleCorpusRule('${esc(r)}',this)">
        <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(short)}</span>
        <span class="dd-badge">${cnt}</span>
      </label>`;
    });
  });
  rulesDd.innerHTML = rulesDdHtml;

  // Populate Tags dropdown
  const tagsDd = document.getElementById('tags-dd');
  let tagsDdHtml = `<div class="dd-top-row"><span>Top tags</span><span class="dd-clear-link" onclick="clearCorpusTags()">Clear</span></div>`;
  topTags.forEach(t => {
    const cnt = tagFreq[t] || 0;
    tagsDdHtml += `<label class="dd-item">
      <input type="checkbox" id="tcb-${esc(t)}" onchange="toggleCorpusTag('${esc(t)}',this)">
      <span style="flex:1;overflow:hidden;text-overflow:ellipsis">${esc(t)}</span>
      <span class="dd-badge">${cnt}</span>
    </label>`;
  });
  tagsDd.innerHTML = tagsDdHtml;

  // ── Chip renderer ──
  function renderChips() {
    const row = document.getElementById('chip-row');
    if (!row) return;
    let html = '';
    // det chip
    if (filterState.detMin > 0)
      html += `<span class="filter-chip">det:&gt;${filterState.detMin}<button onclick="setCorpusDetFilter(0)" title="Remove">×</button></span>`;
    // rule chips
    filterState.rules.forEach(r => {
      html += `<span class="filter-chip">rule:${esc(r.replace(/^T[123]-/,''))}<button onclick="removeCorpusRule('${esc(r)}')" title="Remove">×</button></span>`;
    });
    // tag chips
    filterState.tags.forEach(t => {
      html += `<span class="filter-chip">tag:${esc(t)}<button onclick="removeCorpusTag('${esc(t)}')" title="Remove">×</button></span>`;
    });
    // text chips from query tokens
    parseQueryTokens(filterState.query).chips.forEach(({label, remove}) => {
      html += `<span class="filter-chip">${esc(label)}<button onclick="removeQueryToken('${esc(remove)}')" title="Remove">×</button></span>`;
    });
    row.innerHTML = html;
  }

  function parseQueryTokens(q) {
    // Extract structured tokens and bare text; return { structured, bare, chips }
    const structured = { rule: [], tag: [], det: null, family: [] };
    const chips = [];
    let bare = q;
    // rule:X  tag:X  det:>N  det:<N  family:X
    bare = bare.replace(/rule:(\S+)/gi, (m, v) => { structured.rule.push(v.toLowerCase()); chips.push({label:m, remove:m}); return ''; });
    bare = bare.replace(/tag:(\S+)/gi,  (m, v) => { structured.tag.push(v.toLowerCase());  chips.push({label:m, remove:m}); return ''; });
    bare = bare.replace(/det:[><](\d+)/gi, (m, v) => { structured.det = parseInt(v, 10); chips.push({label:m, remove:m}); return ''; });
    bare = bare.replace(/family:(\S+)/gi,(m, v) => { structured.family.push(v.toLowerCase()); chips.push({label:m, remove:m}); return ''; });
    bare = bare.trim();
    return { structured, bare, chips };
  }

  function renderRows() {
    const { structured, bare } = parseQueryTokens(filterState.query);
    let rows = samples.slice();

    // det filter (quick-filter takes precedence over query det: token)
    const detThreshold = filterState.detMin > 0 ? filterState.detMin : (structured.det || 0);
    if (detThreshold > 0) rows = rows.filter(s => (s.detections||0) >= detThreshold);

    // rule filter (AND for multiple)
    if (filterState.rules.size > 0)
      rows = rows.filter(s => [...filterState.rules].every(r => (s.rule_names||[]).includes(r)));
    if (structured.rule.length)
      rows = rows.filter(s => structured.rule.every(rv => (s.rule_names||[]).some(r => r.toLowerCase().includes(rv))));

    // tag filter (AND for multiple)
    if (filterState.tags.size > 0)
      rows = rows.filter(s => [...filterState.tags].every(t => (s.tags||[]).includes(t)));
    if (structured.tag.length)
      rows = rows.filter(s => structured.tag.every(tv => (s.tags||[]).some(t => t.toLowerCase().includes(tv))));

    // family filter
    if (structured.family.length)
      rows = rows.filter(s => structured.family.every(fv => (s.family||'').toLowerCase().includes(fv)));

    // bare text — match across sha256, name, family, rules, tags
    if (bare) {
      const q = bare.toLowerCase();
      rows = rows.filter(s => [s.sha256, s.name, s.family, ...(s.rule_names||[]), ...(s.tags||[])].filter(Boolean).join(' ').toLowerCase().includes(q));
    }

    rows.sort((a, b) => {
      let av = a[sortCol] ?? (sortCol === 'detections' ? -1 : '');
      let bv = b[sortCol] ?? (sortCol === 'detections' ? -1 : '');
      return typeof av === 'number' ? (av - bv) * sortDir : String(av).localeCompare(String(bv)) * sortDir;
    });

    // ── Pagination ──
    const total = rows.length;
    const { pageSize } = filterState;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    filterState.page = Math.min(filterState.page, totalPages - 1);
    const start = filterState.page * pageSize;
    const end = Math.min(start + pageSize, total);
    const pageRows = rows.slice(start, end);

    const countLabel = total === 0
      ? '0 samples'
      : `${start + 1}–${end} of ${total}${total < samples.length ? ` (filtered from ${samples.length})` : ''}`;
    document.getElementById('corpus-count').textContent = countLabel;

    // Pagination controls
    const pgEl = document.getElementById('corpus-pagination');
    if (pgEl) {
      if (totalPages <= 1) {
        pgEl.innerHTML = '';
      } else {
        const cp = filterState.page;
        pgEl.innerHTML =
          `<button class="det-btn" onclick="setCorpusPage(${cp - 1})"${cp === 0 ? ' disabled' : ''}>‹ Prev</button>` +
          `<span style="color:var(--text-dim);font-size:11px;letter-spacing:.05em">Page ${cp + 1} of ${totalPages}</span>` +
          `<button class="det-btn" onclick="setCorpusPage(${cp + 1})"${cp >= totalPages - 1 ? ' disabled' : ''}>Next ›</button>`;
      }
    }

    document.getElementById('corpus-tbody').innerHTML = pageRows.map(s => {
      const det = s.detections || 0;
      const detCls = det >= 30 ? 'det-high' : det >= 10 ? 'det-med' : 'det-low';
      const fam = s.family ? `<span class="family-badge" style="font-size:9px;padding:1px 5px">${esc(s.family)}</span>` : '<span style="color:var(--text-dim)">—</span>';
      const rules = (s.rule_names||[]).map(r => `<span class="pill ${r.startsWith('T3')?'pill-t3':r.startsWith('T2')?'pill-t2':'pill-t1'}" style="font-size:10px">${esc(r.replace(/^T[123]-/,''))}</span>`).join('');
      const tags = (s.tags||[]).map(t => { const st=tagColor(t); return `<span class="tag" style="font-size:10px;color:${st.color};border-color:${st.borderColor};background:${st.background}">${esc(t)}</span>`; }).join('');
      const vtLink = s.vt_url ? `<a href="${esc(s.vt_url)}" target="_blank" rel="noopener" onclick="event.stopPropagation()" style="color:var(--accent2);text-decoration:none;margin-left:4px;font-size:10px" title="Open in VirusTotal">↗</a>` : '';
      return `<tr data-sha256="${esc(s.sha256)}" style="border-bottom:1px solid var(--border);cursor:pointer" onmouseover="this.style.background='var(--surface2)'" onmouseout="this.style.background=''" onclick="toggleRowExpand('${esc(s.sha256)}')">
        <td style="padding:5px 8px;font-size:11px;white-space:nowrap"><span style="color:var(--text-dim)">${esc((s.sha256||'').slice(0,16))}…</span>${vtLink}</td>
        <td style="padding:5px 8px;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(s.name||'—')}</td>
        <td style="padding:5px 8px;color:var(--text-dim);white-space:nowrap">${(s.first_seen||'').slice(0,10)||'—'}</td>
        <td style="padding:5px 8px;text-align:right" class="${detCls}">${det}</td>
        <td style="padding:5px 8px">${fam}</td>
        <td style="padding:5px 8px">${rules}</td>
        <td style="padding:5px 8px">${tags}</td>
      </tr>`;
    }).join('');
    renderChips();
  }

  // ── Expose filter mutators as page-global so onclick= handlers can call them ──
  window.setCorpusDetFilter = function(n) {
    filterState.detMin = n; filterState.page = 0;
    el.querySelectorAll('.det-btn[data-det]').forEach(b => b.classList.toggle('active', parseInt(b.dataset.det)===n));
    renderRows();
  };
  window.toggleCorpusRule = function(rule, cb) {
    if (cb.checked) filterState.rules.add(rule);
    else filterState.rules.delete(rule);
    filterState.page = 0; renderRows();
  };
  window.removeCorpusRule = function(rule) {
    filterState.rules.delete(rule);
    const cb = document.getElementById('rcb-' + rule);
    if (cb) cb.checked = false;
    filterState.page = 0; renderRows();
  };
  window.clearCorpusRules = function() {
    filterState.rules.clear();
    el.querySelectorAll('[id^="rcb-"]').forEach(cb => cb.checked=false);
    filterState.page = 0; renderRows();
  };
  window.toggleCorpusTag = function(tag, cb) {
    if (cb.checked) filterState.tags.add(tag);
    else filterState.tags.delete(tag);
    filterState.page = 0; renderRows();
  };
  window.removeCorpusTag = function(tag) {
    filterState.tags.delete(tag);
    const cb = document.getElementById('tcb-' + tag);
    if (cb) cb.checked = false;
    filterState.page = 0; renderRows();
  };
  window.clearCorpusTags = function() {
    filterState.tags.clear();
    el.querySelectorAll('[id^="tcb-"]').forEach(cb => cb.checked=false);
    filterState.page = 0; renderRows();
  };
  window.removeQueryToken = function(token) {
    filterState.query = filterState.query.replace(token, '').trim();
    const inp = document.getElementById('corpus-q-main');
    if (inp) inp.value = filterState.query;
    filterState.page = 0; renderRows();
  };
  window.setCorpusPage = function(p) {
    filterState.page = p;
    renderRows();
    el.scrollTop = 0;
  };
  window.setCorpusPageSize = function(n) {
    filterState.pageSize = n; filterState.page = 0;
    el.querySelectorAll('.ps-btn').forEach(b => b.classList.toggle('active', parseInt(b.dataset.ps) === n));
    renderRows();
  };

  renderRows();

  // ── Query input: syntax highlighting + tab-autocomplete ──
  (function() {
    const qInput = document.getElementById('corpus-q-main');
    const qHl    = document.getElementById('corpus-q-hl');
    const qAc    = document.getElementById('corpus-q-ac');

    // Build value sets from corpus data
    const acRules    = [...new Set(samples.flatMap(s => s.rule_names||[]))].sort();
    const acTags     = [...new Set(samples.flatMap(s => s.tags||[]))].sort();
    const acFamilies = [...new Set(samples.map(s => s.family).filter(Boolean))].sort();
    const acKeys     = ['rule:', 'tag:', 'family:', 'det:>'];

    function highlightQuery(text) {
      let out = '';
      let i = 0;
      while (i < text.length) {
        if (text[i] === ' ') { out += ' '; i++; continue; }
        const start = i;
        while (i < text.length && text[i] !== ' ') i++;
        const tok = text.slice(start, i);
        const ml = tok.match(/^(rule:)(\S*)$/i);
        const mt = tok.match(/^(tag:)(\S*)$/i);
        const md = tok.match(/^(det:)([><]?\d*)$/i);
        const mf = tok.match(/^(family:)(\S*)$/i);
        if (ml)      out += `<span class="qs-key">rule:</span><span class="qs-rule-val">${esc(ml[2])}</span>`;
        else if (mt) out += `<span class="qs-key qs-tag-key">tag:</span><span class="qs-tag-val">${esc(mt[2])}</span>`;
        else if (md) out += `<span class="qs-key qs-det-key">det:</span><span class="qs-det-val">${esc(tok.slice(4))}</span>`;
        else if (mf) out += `<span class="qs-key qs-fam-key">family:</span><span class="qs-fam-val">${esc(mf[2])}</span>`;
        else         out += `<span class="qs-bare">${esc(tok)}</span>`;
      }
      return out;
    }

    function updateHighlight() {
      qHl.innerHTML = highlightQuery(qInput.value);
    }

    // Autocomplete state
    let acSuggestions = [];
    let acIndex = -1;

    function getCurrentToken() {
      const pos = qInput.selectionStart || 0;
      const before = qInput.value.slice(0, pos);
      const spaceIdx = before.lastIndexOf(' ');
      return { token: before.slice(spaceIdx + 1), tokenStart: spaceIdx + 1 };
    }

    function getSuggestions(token) {
      const tl = token.toLowerCase();
      if (!tl) return [];
      if (!tl.includes(':')) {
        return acKeys.filter(k => k.startsWith(tl))
          .map(k => ({ display: k, insert: k, type: 'key' }));
      }
      const ci = token.indexOf(':');
      const key = token.slice(0, ci + 1).toLowerCase();
      const val = token.slice(ci + 1).toLowerCase();
      if (key === 'rule:') {
        return acRules.filter(r => r.toLowerCase().includes(val)).slice(0, 15)
          .map(r => ({ display: 'rule:' + r, insert: 'rule:' + r, type: 'rule' }));
      }
      if (key === 'tag:') {
        return acTags.filter(t => t.toLowerCase().includes(val)).slice(0, 15)
          .map(t => ({ display: 'tag:' + t, insert: 'tag:' + t, type: 'tag' }));
      }
      if (key === 'family:') {
        return acFamilies.filter(f => f.toLowerCase().includes(val)).slice(0, 15)
          .map(f => ({ display: 'family:' + f, insert: 'family:' + f, type: 'family' }));
      }
      if (key === 'det:') {
        return ['>5','>10','>25','>50','>100']
          .filter(v => v.startsWith(val || '>'))
          .map(v => ({ display: 'det:' + v, insert: 'det:' + v, type: 'det' }));
      }
      return [];
    }

    const typeColors = {
      rule: 'var(--accent)', tag: '#e0a040',
      family: '#60c080', det: '#e06060', key: 'var(--accent)'
    };

    function renderAc() {
      if (!acSuggestions.length) { qAc.style.display = 'none'; return; }
      qAc.style.display = 'block';
      qAc.innerHTML = acSuggestions.map((s, i) =>
        `<div class="ac-item${i === acIndex ? ' ac-active' : ''}" data-i="${i}" style="color:${typeColors[s.type]||'var(--text)'}">${esc(s.display)}</div>`
      ).join('');
      qAc.querySelectorAll('.ac-item').forEach(item => {
        item.addEventListener('mousedown', e => { e.preventDefault(); applySuggestion(+item.dataset.i); });
      });
    }

    function applySuggestion(i) {
      const s = acSuggestions[i];
      if (!s) return;
      const { tokenStart } = getCurrentToken();
      const pos = qInput.selectionStart || 0;
      const after = qInput.value.slice(pos);
      qInput.value = qInput.value.slice(0, tokenStart) + s.insert + ' ' + after.trimStart();
      const newPos = tokenStart + s.insert.length + 1;
      qInput.setSelectionRange(newPos, newPos);
      filterState.query = qInput.value;
      renderRows();
      updateHighlight();
      hideAc();
    }

    function hideAc() { acSuggestions = []; acIndex = -1; qAc.style.display = 'none'; }

    function updateAc() {
      const { token } = getCurrentToken();
      acSuggestions = getSuggestions(token);
      acIndex = -1;
      renderAc();
    }

    qInput.addEventListener('input', e => {
      filterState.query = e.target.value;
      filterState.page = 0;
      renderRows();
      updateHighlight();
      updateAc();
    });

    qInput.addEventListener('keydown', e => {
      if (e.key === 'ArrowDown') {
        if (!acSuggestions.length) return;
        e.preventDefault();
        acIndex = Math.min(acIndex + 1, acSuggestions.length - 1);
        renderAc();
      } else if (e.key === 'ArrowUp') {
        if (!acSuggestions.length) return;
        e.preventDefault();
        acIndex = Math.max(acIndex - 1, -1);
        renderAc();
      } else if (e.key === 'Tab' || (e.key === 'Enter' && acSuggestions.length)) {
        if (acSuggestions.length) {
          e.preventDefault();
          applySuggestion(acIndex >= 0 ? acIndex : 0);
        }
      } else if (e.key === 'Escape') {
        hideAc();
      }
    });

    qInput.addEventListener('blur', () => { setTimeout(hideAc, 150); });
  })();

  el.querySelectorAll('th.ch').forEach(th => {
    th.addEventListener('click', () => {
      if (sortCol === th.dataset.col) sortDir *= -1;
      else { sortCol = th.dataset.col; sortDir = th.dataset.col === 'detections' ? -1 : 1; }
      filterState.page = 0;
      renderRows();
    });
  });
}

function corpusRowClick(sha256) {
  isTableMode = false;
  isAnalyticsMode = false;
  document.getElementById('btn-table').classList.remove('active');
  document.getElementById('btn-analytics').classList.remove('active');
  document.getElementById('corpus-wrap').style.display = 'none';
  document.getElementById('analytics-wrap').style.display = 'none';
  document.getElementById('family-pills').style.display = '';
  document.getElementById('toolbar').style.display = '';
  if (is3d) document.getElementById('graph-3d').style.display = 'block';
  else document.getElementById('graph-canvas').style.display = 'block';
  requestAnimationFrame(() => window.dispatchEvent(new Event('resize')));
  const node = gData.nodes.find(n => n.id === 'sample:' + sha256);
  if (node) onNodeClick(node);
}

// ── Tag coloring ──────────────────────────────────────────────────────────
function djb2(str) {
  let h = 5381;
  for (let i = 0; i < str.length; i++) h = ((h << 5) + h) ^ str.charCodeAt(i);
  return h >>> 0;
}

const _TAG_PALETTE = [
  {color:'#8a9ab8', borderColor:'#3a4060', background:'rgba(58,64,96,.18)'},
  {color:'#9a7aef', borderColor:'#4a3070', background:'rgba(74,48,112,.18)'},
  {color:'#4f8ef7', borderColor:'#2a4080', background:'rgba(42,64,128,.18)'},
  {color:'#4fef8e', borderColor:'#2a6040', background:'rgba(42,96,64,.18)'},
  {color:'#efb84f', borderColor:'#705020', background:'rgba(112,80,32,.18)'},
  {color:'#ef8e4f', borderColor:'#703020', background:'rgba(112,48,32,.18)'},
  {color:'#38bdf8', borderColor:'#1a5a80', background:'rgba(26,90,128,.18)'},
];

function tagColor(tag) {
  const t = tag.toLowerCase();
  // Threat
  if (['spreader','trojan','ransomware','backdoor','rootkit','exploit','rat','worm'].some(k => t.includes(k)))
    return {color:'#ef5a5a', borderColor:'#8a2020', background:'rgba(239,90,90,.12)'};
  // Delivery/loader
  if (['dropper','downloader','loader','installer','injector','bundler'].some(k => t.includes(k)))
    return {color:'#efb84f', borderColor:'#7a5010', background:'rgba(239,184,79,.12)'};
  // Evasion
  if (['obfuscated','detect-debug-env','anti-vm','packer','encrypted','anti-debug'].some(k => t.includes(k)))
    return {color:'#ef8e4f', borderColor:'#7a4010', background:'rgba(239,142,79,.12)'};
  // Network/C2
  if (['c2','network','botnet'].some(k => t.includes(k)))
    return {color:'#4f8ef7', borderColor:'#1a3a80', background:'rgba(79,142,247,.12)'};
  // Signed/trusted
  if (['signed','trusted'].some(k => t.includes(k)))
    return {color:'#4fef8e', borderColor:'#1a6030', background:'rgba(79,239,142,.12)'};
  // Hash fallback
  return _TAG_PALETTE[djb2(tag) % _TAG_PALETTE.length];
}

// ── Corpus dropdown toggle ────────────────────────────────────────────────
function toggleCorpusDropdown(id) {
  const dd = document.getElementById(id);
  if (!dd) return;
  const wasOpen = dd.style.display !== 'none';
  // Close all dropdowns first
  document.querySelectorAll('.filter-dropdown').forEach(d => d.style.display = 'none');
  if (!wasOpen) dd.style.display = 'block';
}
// Close dropdowns on outside click
document.addEventListener('click', e => {
  if (!e.target.closest('.filter-dropdown-wrap'))
    document.querySelectorAll('.filter-dropdown').forEach(d => d.style.display = 'none');
});

// ── Row expansion ─────────────────────────────────────────────────────────
const sampleDetailCache = {};

function toggleRowExpand(sha256) {
  const existing = document.getElementById('expand-' + sha256);
  if (existing) { existing.remove(); return; }
  const tr = document.querySelector(`tr[data-sha256="${sha256}"]`);
  if (!tr) return;
  const expandTr = document.createElement('tr');
  expandTr.id = 'expand-' + sha256;
  expandTr.innerHTML = `<td colspan="7" style="padding:0;border-bottom:2px solid var(--border)">
    <div class="row-expand" id="expand-body-${sha256}">
      <div style="color:var(--text-dim);padding:4px;font-size:11px">Loading…</div>
    </div>
  </td>`;
  tr.after(expandTr);
  loadExpandDetail(sha256);
}

function loadExpandDetail(sha256) {
  if (sampleDetailCache[sha256]) {
    renderExpandDetail(sha256, sampleDetailCache[sha256]);
    return;
  }
  fetch(`/api/sample/${sha256}`).then(r => r.json()).then(data => {
    sampleDetailCache[sha256] = data;
    renderExpandDetail(sha256, data);
  }).catch(e => {
    const body = document.getElementById('expand-body-' + sha256);
    if (body) body.innerHTML = `<div style="color:var(--danger);font-size:11px">Failed: ${e}</div>`;
  });
}

function renderExpandDetail(sha256, d) {
  const body = document.getElementById('expand-body-' + sha256);
  if (!body) return;
  const det = d.detections || 0;
  const detCls = det >= 30 ? 'det-high' : det >= 10 ? 'det-med' : 'det-low';

  let html = `<div class="expand-header-row">
    <span class="det-count ${detCls}" style="font-size:18px">${det}</span>
    <span style="font-size:10px;color:var(--text-dim)">det</span>
    ${d.family ? `<span class="family-badge" style="font-size:10px;padding:2px 7px">${esc(d.family)}</span>` : ''}
    ${d.file_type ? `<span style="font-size:10px;color:var(--text-dim)">${esc(d.file_type)}</span>` : ''}
    ${d.first_seen ? `<span style="font-size:10px;color:var(--text-dim)">${d.first_seen.slice(0,10)}</span>` : ''}
    ${d.last_seen ? `<span style="font-size:10px;color:var(--text-dim)">→ ${d.last_seen.slice(0,10)}</span>` : ''}
  </div>`;

  if (d.names && d.names.length > 1) {
    html += `<div class="expand-section"><div class="expand-section-label">Names</div>
      <div style="font-size:11px;color:var(--text-dim)">${d.names.slice(0,8).map(n=>esc(n)).join(' · ')}</div>
    </div>`;
  }

  if (d.tags && d.tags.length) {
    html += `<div class="expand-section"><div class="expand-section-label">Tags</div>`;
    html += d.tags.map(t => { const st=tagColor(t); return `<span class="tag" style="font-size:9px;color:${st.color};border-color:${st.borderColor};background:${st.background}">${esc(t)}</span>`; }).join('');
    html += `</div>`;
  }

  if (d.rule_matches && d.rule_matches.length) {
    const sorted = [...d.rule_matches].sort((a,b) => (b.tier||'').localeCompare(a.tier||''));
    html += `<div class="expand-section"><div class="expand-section-label">Rule Hits (${sorted.length})</div>`;
    sorted.forEach(m => {
      const cls = m.tier==='T3'?'pill-t3':m.tier==='T2'?'pill-t2':'pill-t1';
      let excerpts = [];
      try { excerpts = JSON.parse(m.matched_strings_json||'[]').slice(0,2); } catch(e) {}
      const excerptHtml = excerpts.length
        ? `<span style="font-size:9px;color:var(--text-dim);margin-left:6px">${excerpts.map(h=>esc(h.data||h.pattern||'')).join(' · ')}</span>`
        : '';
      html += `<div style="margin:2px 0"><span class="pill ${cls}" style="font-size:9px">${esc(m.rule_name)}</span>${excerptHtml}</div>`;
    });
    html += `</div>`;
  }

  if (d.provider_references && d.provider_references.length) {
    html += `<div class="expand-section"><div class="expand-section-label">Providers</div>`;
    d.provider_references.forEach(p => {
      html += `<span class="tag" style="font-size:9px;border-color:var(--warn);color:var(--warn)">${esc(p)}</span>`;
    });
    html += `</div>`;
  }

  if (d.embedded_urls && d.embedded_urls.length) {
    html += `<div class="expand-section"><div class="expand-section-label">Embedded URLs (${d.embedded_urls.length})</div>
      <div class="url-list">`;
    d.embedded_urls.slice(0,10).forEach(u => { html += `<div>${esc(u.id||u.url||JSON.stringify(u))}</div>`; });
    if (d.embedded_urls.length > 10) html += `<div style="color:var(--text-dim)">…${d.embedded_urls.length-10} more</div>`;
    html += `</div></div>`;
  }

  if (d.pe_info && d.pe_info.imphash) {
    html += `<div class="expand-section"><div class="expand-section-label">PE</div>
      <div class="kv-grid">
        <span class="kv-k">imphash</span><span class="kv-v" style="font-size:10px">${esc(d.pe_info.imphash)}</span>
        ${d.pe_info.timestamp ? `<span class="kv-k">timestamp</span><span class="kv-v">${esc(d.pe_info.timestamp)}</span>` : ''}
      </div></div>`;
  }

  if (d.scan_text) {
    html += `<div class="expand-section">
      <details>
        <summary style="font-size:10px;letter-spacing:.1em;color:var(--text-dim);text-transform:uppercase;cursor:pointer;padding-bottom:3px;border-bottom:1px solid var(--border)">Scan Text</summary>
        <pre class="scan-text-pre">${esc(d.scan_text)}</pre>
      </details></div>`;
  }

  html += `<div class="expand-actions">`;
  if (d.vt_url)
    html += `<a href="${esc(d.vt_url)}" target="_blank" rel="noopener" class="expand-btn">Open in VirusTotal ↗</a>`;
  html += `<button class="expand-btn" onclick="corpusRowClick('${esc(sha256)}')">View in Graph →</button>`;
  html += `<button class="expand-btn" onclick="navigator.clipboard.writeText('${esc(sha256)}').then(()=>showToast('SHA256 copied'))">Copy SHA256</button>`;
  html += `</div>`;

  body.innerHTML = html;
}

// ── Analytics toggle ──────────────────────────────────────────────────────
document.getElementById('btn-analytics').addEventListener('click', () => {
  isAnalyticsMode = !isAnalyticsMode;
  document.getElementById('btn-analytics').classList.toggle('active', isAnalyticsMode);
  const canvasEl = document.getElementById('graph-canvas');
  const threeDEl = document.getElementById('graph-3d');
  const pillsEl  = document.getElementById('family-pills');
  const legendEl = document.getElementById('graph-legend');
  const toolbarEl = document.getElementById('toolbar');
  const corpusEl = document.getElementById('corpus-wrap');
  const analyticsEl = document.getElementById('analytics-wrap');
  if (isAnalyticsMode) {
    // Deactivate table mode if active
    if (isTableMode) {
      isTableMode = false;
      document.getElementById('btn-table').classList.remove('active');
      corpusEl.style.display = 'none';
    }
    canvasEl.style.display = 'none';
    threeDEl.style.display = 'none';
    pillsEl.style.display  = 'none';
    legendEl.style.display = 'none';
    toolbarEl.style.display = 'none';
    setDetailOpen(false);
    analyticsEl.style.display = 'block';
    loadAnalytics();
  } else {
    analyticsEl.style.display = 'none';
    pillsEl.style.display   = '';
    legendEl.style.display  = '';
    toolbarEl.style.display = '';
    if (is3d) threeDEl.style.display = 'block';
    else canvasEl.style.display = 'block';
    setDetailOpen(!!selectedNode);
    requestAnimationFrame(() => window.dispatchEvent(new Event('resize')));
  }
});

// ── Orbit mode ───────────────────────────────────────────────────────────
function drawDemoOrb() {
  const canvas = document.getElementById('demo-orb-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const S = 22;
  canvas.width = S * dpr;
  canvas.height = S * dpr;
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, S, S);
  const cx = S / 2, cy = S / 2, r = S * 0.32;
  // Rotating ring segments
  const t = Date.now() / 2000;
  ctx.lineWidth = 1.4;
  ctx.lineCap = 'round';
  for (let i = 0; i < 3; i++) {
    const a = t + (i * Math.PI * 2 / 3);
    ctx.beginPath();
    ctx.arc(cx, cy, r, a, a + 1.2);
    ctx.strokeStyle = `hsla(${38 + i * 12}, 80%, ${60 + i * 5}%, ${isDemoMode ? 0.9 : 0.5})`;
    ctx.stroke();
  }
  // Center dot
  ctx.beginPath();
  ctx.arc(cx, cy, 1.5, 0, Math.PI * 2);
  ctx.fillStyle = isDemoMode ? '#f7b64f' : 'rgba(247,182,79,.5)';
  ctx.fill();
}
setInterval(drawDemoOrb, 50);
requestAnimationFrame(drawDemoOrb);

let _demoOrbitRaf = null;
function startDemoOrbit() {
  if (_demoOrbitRaf) return;
  const dist = graph3d ? graph3d.cameraPosition().z || 600 : 600;
  let angle = 0;
  function tick() {
    if (!isDemoMode || !graph3d) { _demoOrbitRaf = null; return; }
    angle += 0.0012;
    const x = dist * Math.sin(angle);
    const z = dist * Math.cos(angle);
    const y = dist * 0.35 * Math.sin(angle * 0.25);
    graph3d.cameraPosition({ x, y, z }, { x: 0, y: 0, z: 0 }, 0);
    _demoOrbitRaf = requestAnimationFrame(tick);
  }
  _demoOrbitRaf = requestAnimationFrame(tick);
}
function stopDemoOrbit() {
  if (_demoOrbitRaf) { cancelAnimationFrame(_demoOrbitRaf); _demoOrbitRaf = null; }
}

document.getElementById('btn-demo').addEventListener('click', () => {
  if (!isDemoMode) {
    // Save state to restore later
    demoState = {
      sidebarHidden: document.getElementById('layout').classList.contains('sidebar-hidden'),
      was3d: is3d,
      wasT3: t3OnlyMode,
      wasSubstrate: substrateMode,
    };
    isDemoMode = true;
    document.getElementById('btn-demo').classList.add('active');

    // Close analytics pane if open
    if (isAnalyticsMode) {
      isAnalyticsMode = false;
      document.getElementById('btn-analytics').classList.remove('active');
      document.getElementById('analytics-wrap').style.display = 'none';
    }

    // Hide sidebar
    if (!demoState.sidebarHidden) {
      document.getElementById('layout').classList.add('sidebar-hidden');
    }
    // Hide detail panel, pills, legend, toolbar
    setDetailOpen(false);
    document.getElementById('family-pills').style.display = 'none';
    document.getElementById('graph-legend').style.display = 'none';
    document.getElementById('toolbar').style.display = 'none';

    // Enable T3 + Substrate if not already
    if (!t3OnlyMode) {
      t3OnlyMode = true;
      document.getElementById('btn-t3').classList.add('active');
    }
    if (!substrateMode) {
      substrateMode = true;
      document.getElementById('btn-substrate').classList.add('active');
    }
    applyFilter();

    // Switch to 3D
    if (!is3d) {
      is3d = true;
      document.getElementById('btn-3d').textContent = '2D';
      document.getElementById('btn-3d').classList.add('active');
      if (!graph3d) initGraph3d();
      else {
        document.getElementById('graph-3d').style.display = 'block';
        document.getElementById('graph-canvas').style.display = 'none';
        compute3dFamilyCentroids();
        start3dLabelLoop();
      }
    }

    // Show logo watermark
    document.getElementById('demo-logo').classList.add('visible');

    // Start 3D orbit
    startDemoOrbit();

    // Resize after sidebar transition
    setTimeout(() => window.dispatchEvent(new Event('resize')), 260);

  } else {
    // Exit demo mode
    isDemoMode = false;
    document.getElementById('btn-demo').classList.remove('active');
    document.getElementById('demo-logo').classList.remove('visible');

    // Stop orbit
    stopDemoOrbit();

    // Restore sidebar
    if (demoState && !demoState.sidebarHidden) {
      document.getElementById('layout').classList.remove('sidebar-hidden');
    }

    // Restore filters
    if (demoState && !demoState.wasT3) {
      t3OnlyMode = false;
      document.getElementById('btn-t3').classList.remove('active');
    }
    if (demoState && !demoState.wasSubstrate) {
      substrateMode = false;
      document.getElementById('btn-substrate').classList.remove('active');
    }
    applyFilter();

    // Restore 2D if it wasn't 3D before
    if (demoState && !demoState.was3d) {
      is3d = false;
      document.getElementById('btn-3d').textContent = '3D';
      document.getElementById('btn-3d').classList.remove('active');
      document.getElementById('graph-3d').style.display = 'none';
      document.getElementById('graph-3d-labels').style.display = 'none';
      document.getElementById('graph-canvas').style.display = 'block';
    }

    // Restore chrome
    document.getElementById('family-pills').style.display = '';
    document.getElementById('graph-legend').style.display = '';
    document.getElementById('toolbar').style.display = '';

    demoState = null;
    setTimeout(() => window.dispatchEvent(new Event('resize')), 260);
  }
});

function loadAnalytics() {
  if (analyticsCache) { renderAnalytics(analyticsCache); return; }
  document.getElementById('atab-corpus').style.opacity = '0.5';
  fetch('/api/analytics').then(r => r.json()).then(data => {
    analyticsCache = data;
    document.getElementById('atab-corpus').style.opacity = '1';
    renderAnalytics(data);
  }).catch(e => {
    document.getElementById('atab-corpus').innerHTML = `<div style="color:var(--danger);padding:20px">Failed: ${e}</div>`;
  });
}

let frontierCache = null;
let frontierCharts = {};
function loadFrontier() {
  if (frontierCache) { renderFrontier(frontierCache); return; }
  document.getElementById('atab-frontier').style.opacity = '0.5';
  fetch('/api/analytics/frontier').then(r => r.json()).then(data => {
    frontierCache = data;
    document.getElementById('atab-frontier').style.opacity = '1';
    renderFrontier(data);
  }).catch(e => {
    document.getElementById('atab-frontier').innerHTML = `<div style="color:var(--danger);padding:20px">Failed: ${e}</div>`;
  });
}

// ── Analytics tab switching ──────────────────────────────────────────────
document.querySelectorAll('.analytics-tab').forEach(btn => {
  btn.addEventListener('click', () => {
    const tab = btn.dataset.atab;
    document.querySelectorAll('.analytics-tab').forEach(b => b.classList.toggle('active', b.dataset.atab === tab));
    document.querySelectorAll('.analytics-pane').forEach(p => p.style.display = p.id === 'atab-' + tab ? '' : 'none');
    if (tab === 'corpus') loadAnalytics();
    else if (tab === 'frontier') loadFrontier();
  });
});

// ── Cross-chart filter state ──────────────────────────────────────────────
let analyticsFilter = { archetype: null, family: null, platform: null };
function clearAnalyticsFilter() {
  analyticsFilter = { archetype: null, family: null, platform: null };
  document.getElementById('pipeline-filter-badge').classList.remove('visible');
  if (analyticsCache) renderAnalytics(analyticsCache);
}
document.getElementById('pipeline-filter-badge').addEventListener('click', clearAnalyticsFilter);

function renderAnalytics(data) {
  // Destroy existing charts
  Object.values(analyticsCharts).forEach(c => { if (c && c.destroy) c.destroy(); });
  analyticsCharts = {};

  // Chart.js global dark theme
  Chart.defaults.color = '#5a6070';
  Chart.defaults.borderColor = '#252a38';
  Chart.defaults.font.family = "'JetBrains Mono','Fira Code',monospace";
  Chart.defaults.font.size = 11;
  // Register datalabels plugin globally
  Chart.register(ChartDataLabels);
  // But disable by default — enable per-chart
  Chart.defaults.plugins.datalabels = { display: false };

  renderFunnelChart(data.attribution_funnel);
  renderArchetypeChart(data.archetype_distribution);
  renderTimelineChart(data.corpus_timeline);
  renderYieldChart(data.rule_yield);
  renderDetectionTreemap(data.detection_distribution);
  renderFileTypeTreemap(data.file_type_distribution);
  renderScatterPlot(data.sample_scatter);
  renderHeatmap(data.rule_time_heatmap);
  renderPipelineTable(data.family_pipeline);

}

function renderFunnelChart(d) {
  const ctx = document.getElementById('chart-funnel');
  analyticsCharts.funnel = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: ['Corpus', 'T1 Hits', 'T2 Hits', 'T3 Attributed', 'Seeded'],
      datasets: [{
        data: [d.total, d.t1_hits, d.t2_hits, d.t3_attributed, d.seeds_count],
        backgroundColor: ['#38bdf8', '#4f8ef7', '#7c5aef', '#c084fc', '#4fef8e'],
        borderRadius: 4,
        barThickness: 24,
      }]
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      plugins: {
        legend: { display: false },
        datalabels: {
          display: true, anchor: 'end', align: 'right', color: '#c8ccd8', font: { size: 10 },
          formatter: (val) => {
            const pct = d.total ? ((val / d.total) * 100).toFixed(1) : 0;
            return val.toLocaleString() + ' (' + pct + '%)';
          }
        },
        tooltip: {
          callbacks: {
            label: (ctx) => {
              const val = ctx.parsed.x;
              const pct = d.total ? ((val / d.total) * 100).toFixed(1) : 0;
              return `${val.toLocaleString()} (${pct}%)`;
            }
          }
        }
      },
      scales: {
        x: { grid: { color: '#1a1e28' } },
        y: { grid: { display: false } }
      }
    }
  });
}

function renderArchetypeChart(d) {
  const archs = d.archetypes.filter(a => a.t2_signal_samples > 0 || a.t3_confirmed_samples > 0);
  const ctx = document.getElementById('chart-archetype');
  if (analyticsCharts.archetype) analyticsCharts.archetype.destroy();
  analyticsCharts.archetype = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: archs.map(a => a.id),
      datasets: [
        {
          label: 'T2 Signal',
          data: archs.map(a => a.t2_signal_samples),
          backgroundColor: '#efb84f',
          borderRadius: 3,
        },
        {
          label: 'T3 Confirmed',
          data: archs.map(a => a.t3_confirmed_samples),
          backgroundColor: '#4fef8e',
          borderRadius: 3,
        }
      ]
    },
    options: {
      responsive: true,
      plugins: {
        legend: { position: 'top', labels: { boxWidth: 12, padding: 12 } },
        datalabels: {
          display: (ctx) => ctx.dataset.data[ctx.dataIndex] > 0,
          anchor: 'end', align: 'top', color: '#c8ccd8', font: { size: 9 },
          formatter: (val) => val > 0 ? val : '',
        },
        tooltip: {
          callbacks: {
            afterLabel: (ctx) => {
              const arch = archs[ctx.dataIndex];
              return arch.name + '\nFamilies: ' + arch.families.join(', ');
            }
          }
        }
      },
      scales: {
        x: { grid: { display: false } },
        y: {
          type: archLogScale ? 'logarithmic' : 'linear',
          grid: { color: '#1a1e28' },
          beginAtZero: !archLogScale,
          min: archLogScale ? 1 : undefined,
        }
      },
      onClick: (evt, elements) => {
        if (!elements.length) return;
        const arch = archs[elements[0].dataIndex];
        if (arch) {
          analyticsFilter.archetype = arch.id;
          document.getElementById('pipeline-filter-badge').classList.add('visible');
          if (analyticsCache) renderPipelineTable(analyticsCache.family_pipeline);
        }
      }
    }
  });
}

function renderTimelineChart(d) {
  const months = d.months;
  const ctx = document.getElementById('chart-timeline');
  analyticsCharts.timeline = new Chart(ctx, {
    type: 'line',
    data: {
      labels: months.map(m => m.month),
      datasets: [
        {
          label: 'Total',
          data: months.map(m => m.total),
          borderColor: '#8890a0',
          backgroundColor: 'rgba(90,96,112,0.1)',
          fill: true,
          tension: 0.3,
          pointRadius: 2,
          datalabels: { display: (ctx) => ctx.dataIndex === months.length - 1 || months[ctx.dataIndex].total > 100,
            anchor: 'end', align: 'top', color: '#8890a0', font: { size: 9 },
            formatter: (val) => val > 0 ? val : '' },
        },
        {
          label: 'T2 Hits',
          data: months.map(m => m.t2_hits),
          borderColor: '#efb84f',
          backgroundColor: 'rgba(239,184,79,0.15)',
          fill: true,
          tension: 0.3,
          pointRadius: 2,
        },
        {
          label: 'T3 Families (cumulative)',
          data: months.map(m => m.attributed),
          borderColor: '#4fef8e',
          backgroundColor: 'rgba(79,239,142,0.2)',
          fill: true,
          tension: 0.3,
          pointRadius: 2,
        }
      ]
    },
    options: {
      responsive: true,
      plugins: {
        legend: { position: 'top', labels: { boxWidth: 12, padding: 12 } },
        zoom: {
          zoom: {
            drag: { enabled: true, backgroundColor: 'rgba(79,142,247,0.15)', borderColor: '#4f8ef7', borderWidth: 1 },
            mode: 'x',
            onZoom: () => { document.getElementById('timeline-reset-zoom').style.display = ''; },
          },
          pan: {
            enabled: true,
            mode: 'x',
          },
          limits: {
            x: { minRange: 2 },
          },
        },
      },
      scales: {
        x: {
          grid: { display: false },
          ticks: { maxTicksLimit: 12 }
        },
        y: { grid: { color: '#1a1e28' }, beginAtZero: true }
      }
    }
  });

  document.getElementById('timeline-reset-zoom').addEventListener('click', () => {
    analyticsCharts.timeline.resetZoom();
    document.getElementById('timeline-reset-zoom').style.display = 'none';
  });
  ctx.addEventListener('dblclick', () => {
    analyticsCharts.timeline.resetZoom();
    document.getElementById('timeline-reset-zoom').style.display = 'none';
  });
}

function renderYieldChart(d) {
  const rules = d.rules;
  const ctx = document.getElementById('chart-yield');
  analyticsCharts.yield = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: rules.map(r => r.name.replace(/^T[123]-/, '')),
      datasets: [
        {
          label: 'High (10+)',
          data: rules.map(r => r.high_det),
          backgroundColor: '#ef5a5a',
        },
        {
          label: 'Med (3-9)',
          data: rules.map(r => r.med_det),
          backgroundColor: '#efb84f',
        },
        {
          label: 'Low (0-2)',
          data: rules.map(r => r.low_det),
          backgroundColor: '#5a6070',
        }
      ]
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { position: 'top', labels: { boxWidth: 12, padding: 12 } },
        datalabels: {
          display: (ctx) => ctx.datasetIndex === 0,
          anchor: 'end', align: 'right', color: '#8890a0', font: { size: 9 },
          formatter: (val, ctx) => rules[ctx.dataIndex].total_hits,
        },
        tooltip: {
          callbacks: {
            title: (items) => {
              const r = rules[items[0].dataIndex];
              return r.tier + '-' + items[0].label + ' (' + r.total_hits + ' total)';
            }
          }
        }
      },
      scales: {
        x: { stacked: true, grid: { color: '#1a1e28' } },
        y: {
          stacked: true,
          grid: { display: false },
          ticks: { font: { size: 10 } }
        }
      }
    }
  });
  // Set canvas height to fit all bars; the scroll container caps the visible area
  ctx.style.height = Math.max(300, rules.length * 22) + 'px';
}

function renderDetectionTreemap(d) {
  const bands = d.bands;
  const total = bands.reduce((s, b) => s + b.count, 0);
  const colors = ['#5a6070', '#7c5aef', '#4f8ef7', '#efb84f', '#ef8e4f', '#ef5a5a'];
  const ctx = document.getElementById('chart-detection');
  analyticsCharts.detection = new Chart(ctx, {
    type: 'treemap',
    data: {
      datasets: [{
        tree: bands.map((b, i) => ({ band: b.band, count: b.count, color: colors[i] || '#5a6070' })),
        key: 'count',
        labels: { display: true, font: { size: 11 },
          formatter: (c) => c.raw._data ? [c.raw._data.band + ' det', c.raw._data.count.toLocaleString()] : '' },
        backgroundColor: (c) => c.raw && c.raw._data ? c.raw._data.color : '#5a6070',
        borderColor: '#13161e',
        borderWidth: 2,
        spacing: 2,
      }]
    },
    options: {
      responsive: true,
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => items[0]?.raw?._data ? items[0].raw._data.band + ' detections' : '',
            label: (item) => {
              const d = item.raw?._data;
              if (!d) return '';
              const pct = ((d.count / total) * 100).toFixed(1);
              return `${d.count.toLocaleString()} samples (${pct}%)`;
            }
          }
        }
      }
    }
  });
}

function renderFileTypeTreemap(d) {
  const platforms = d.platforms;
  const pColors = {
    'Windows PE': '#ef8e4f', '.NET': '#c084fc', 'Go (PE)': '#4fef8e', 'Python (PE)': '#4f8ef7',
    'Python': '#2d6fd6', 'ELF': '#38bdf8', 'PowerShell': '#efb84f', 'Text': '#8890a0',
    'Android': '#e06060', 'VBA': '#d4a843', 'Shell script': '#6dd4a0', 'JavaScript': '#f0db4f',
    'Java': '#ef5a5a', 'Other': '#5a6070',
  };
  const ctx = document.getElementById('chart-filetype');
  analyticsCharts.filetype = new Chart(ctx, {
    type: 'treemap',
    data: {
      datasets: [{
        tree: platforms.map(p => ({ platform: p.platform, count: p.count, color: pColors[p.platform] || '#5a6070' })),
        key: 'count',
        labels: { display: true, font: { size: 11 },
          formatter: (c) => c.raw._data ? [c.raw._data.platform, c.raw._data.count.toLocaleString()] : '' },
        backgroundColor: (c) => c.raw && c.raw._data ? c.raw._data.color : '#5a6070',
        borderColor: '#13161e',
        borderWidth: 2,
        spacing: 2,
      }]
    },
    options: {
      responsive: true,
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => items[0]?.raw?._data?.platform || '',
            label: (item) => {
              const d = item.raw?._data;
              if (!d) return '';
              const total = platforms.reduce((s, p) => s + p.count, 0);
              const pct = ((d.count / total) * 100).toFixed(1);
              return `${d.count.toLocaleString()} samples (${pct}%)`;
            }
          }
        }
      },
      onClick: (evt, elements) => {
        if (!elements.length) return;
        const el = elements[0];
        const d = el.element.$context?.raw?._data;
        if (d) {
          analyticsFilter.platform = d.platform;
          document.getElementById('pipeline-filter-badge').classList.add('visible');
          if (analyticsCache) renderPipelineTable(analyticsCache.family_pipeline);
        }
      }
    }
  });
}

function renderScatterPlot(d) {
  const tierColors = { 0: '#5a6070', 1: '#38bdf8', 2: '#efb84f', 3: '#4fef8e' };
  const tierLabels = { 0: 'No rule match', 1: 'T1 only', 2: 'T2', 3: 'T3 attributed' };
  const datasets = [0, 1, 2, 3].map(tier => ({
    label: tierLabels[tier],
    data: d.samples.filter(s => s.tier === tier).map(s => ({
      x: s.fs ? new Date(s.fs).getTime() : null,
      y: s.det,
      family: s.fam,
      name: s.name,
      sha: s.sha,
    })).filter(p => p.x),
    backgroundColor: tierColors[tier],
    pointRadius: tier === 3 ? 4 : tier === 2 ? 3 : 2,
    pointHoverRadius: 6,
  }));
  // Clamp x-axis to the earliest T3-attributed sample so pre-AI noise doesn't dominate
  const t3Dates = d.samples.filter(s => s.tier === 3 && s.fs).map(s => new Date(s.fs).getTime());
  const xMin = t3Dates.length ? Math.min(...t3Dates) : undefined;
  const ctx = document.getElementById('chart-scatter');
  analyticsCharts.scatter = new Chart(ctx, {
    type: 'scatter',
    data: { datasets },
    options: {
      responsive: true,
      plugins: {
        legend: { position: 'top', labels: { boxWidth: 8, padding: 10, usePointStyle: true } },
        tooltip: {
          callbacks: {
            title: (items) => {
              const p = items[0]?.raw;
              return p ? (p.family || p.name || p.sha?.substring(0, 12)) : '';
            },
            label: (item) => {
              const d = item.raw;
              const date = new Date(d.x).toISOString().split('T')[0];
              return `${date}  det: ${d.y}`;
            }
          }
        },
        zoom: {
          zoom: {
            drag: { enabled: true, backgroundColor: 'rgba(79,142,247,0.15)', borderColor: '#4f8ef7', borderWidth: 1, threshold: 8 },
            mode: 'xy',
            onZoom: () => { document.getElementById('scatter-reset-zoom').style.display = ''; },
          },
          pan: {
            enabled: false,
          },
          limits: {
            x: { minRange: 1000 * 60 * 60 * 24 * 30 },
            y: { minRange: 5 },
          },
        },
      },
      scales: {
        x: {
          type: 'time',
          min: xMin,
          time: { unit: 'month', tooltipFormat: 'yyyy-MM-dd' },
          grid: { color: '#1a1e28' },
          title: { display: true, text: 'First Seen', color: '#5a6070' }
        },
        y: {
          grid: { color: '#1a1e28' },
          title: { display: true, text: 'Detections', color: '#5a6070' },
          beginAtZero: true
        }
      },
      onClick: (evt, elements) => {
        if (!elements.length) return;
        const pt = elements[0].element.$context?.raw;
        if (pt?.family) {
          analyticsFilter.family = pt.family;
          document.getElementById('pipeline-filter-badge').classList.add('visible');
          if (analyticsCache) renderPipelineTable(analyticsCache.family_pipeline);
        }
      }
    }
  });

  document.getElementById('scatter-reset-zoom').addEventListener('click', () => {
    analyticsCharts.scatter.resetZoom();
    document.getElementById('scatter-reset-zoom').style.display = 'none';
  });
  ctx.addEventListener('dblclick', () => {
    analyticsCharts.scatter.resetZoom();
    document.getElementById('scatter-reset-zoom').style.display = 'none';
  });
}

function renderHeatmap(d) {
  const canvas = document.getElementById('chart-heatmap');
  const ctx = canvas.getContext('2d');
  const cells = d.cells;
  if (!cells.length) { ctx.fillStyle = '#5a6070'; ctx.fillText('No data', 10, 20); return; }

  const rules = [...new Set(cells.map(c => c.rule))].sort();
  const months = [...new Set(cells.map(c => c.month))].sort();
  const lookup = {};
  cells.forEach(c => { lookup[c.rule + '|' + c.month] = c.count; });
  const maxCount = Math.max(...cells.map(c => c.count), 1);

  // Compute dimensions to fill available width
  const container = canvas.parentElement;
  const availW = container.clientWidth || 800;
  const labelW = 300, headerH = 90, padR = 10;
  const cellW = Math.max(36, Math.floor((availW - labelW - padR) / months.length));
  const cellH = 20;
  const w = labelW + months.length * cellW + padR;
  const h = headerH + rules.length * cellH + 10;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  canvas.style.width = w + 'px';
  canvas.style.height = h + 'px';
  ctx.scale(dpr, dpr);

  ctx.fillStyle = '#13161e';
  ctx.fillRect(0, 0, w, h);

  // Month headers (vertical)
  ctx.save();
  ctx.font = '9px JetBrains Mono, monospace';
  ctx.fillStyle = '#8890a0';
  months.forEach((m, i) => {
    ctx.save();
    const MON = ['JAN','FEB','MAR','APR','MAY','JUN','JUL','AUG','SEP','OCT','NOV','DEC'];
    const [y, mo] = m.split('-');
    const label = MON[parseInt(mo, 10) - 1] + '-' + y;  // "2026-08" → "AUG-2026"
    ctx.translate(labelW + i * cellW + cellW / 2, headerH - 2);
    ctx.rotate(-Math.PI / 2);
    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillText(label, 2, 0);
    ctx.restore();
  });
  ctx.restore();

  // Rule labels
  ctx.font = '9px JetBrains Mono, monospace';
  ctx.fillStyle = '#8890a0';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  rules.forEach((r, ri) => {
    ctx.fillText(r.replace(/^T[23]-/, '').substring(0, 38), labelW - 8, headerH + ri * cellH + cellH / 2);
  });

  // Heat cells
  rules.forEach((r, ri) => {
    months.forEach((m, mi) => {
      const v = lookup[r + '|' + m] || 0;
      const intensity = v ? Math.min(v / maxCount, 1) : 0;
      const x = labelW + mi * cellW;
      const y = headerH + ri * cellH;
      if (v > 0) {
        // Blue-purple heat ramp
        const r_ = Math.round(30 + intensity * 80);
        const g = Math.round(40 + intensity * 60);
        const b = Math.round(80 + intensity * 170);
        ctx.fillStyle = `rgb(${r_}, ${g}, ${b})`;
      } else {
        ctx.fillStyle = '#1a1e28';
      }
      ctx.fillRect(x + 1, y + 1, cellW - 2, cellH - 2);
      if (v > 0) {
        ctx.fillStyle = intensity > 0.4 ? '#e0e4ec' : '#6a7080';
        ctx.font = '9px JetBrains Mono, monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(v, x + cellW / 2, y + cellH / 2);
      }
    });
  });
}

// ── Archetype log/linear toggle ──────────────────────────────────────────
let archLogScale = false;
document.getElementById('arch-scale-toggle').addEventListener('click', () => {
  archLogScale = !archLogScale;
  const btn = document.getElementById('arch-scale-toggle');
  btn.textContent = archLogScale ? 'LIN' : 'LOG';
  btn.classList.toggle('active', archLogScale);
  if (analyticsCache) renderArchetypeChart(analyticsCache.archetype_distribution);
});


function renderPipelineTable(d) {
  const sumEl = document.getElementById('pipeline-summary');
  sumEl.innerHTML = [
    ['Published', d.published, '#4fef8e'],
    ['Confirmed', d.confirmed, '#4f8ef7'],
    ['Pending RE', d.pending_re, '#efb84f'],
    ['Retracted', d.retracted, '#ef5a5a'],
  ].map(([label, n, color]) =>
    `<span class="ps-item"><b style="color:${color}">${n}</b> ${label}</span>`
  ).join('<span class="ps-item" style="color:var(--border)">|</span>') +
  `<span class="ps-item" style="margin-left:auto"><b style="color:var(--text)">${d.total_seeds}</b> seeds</span>`;

  let families = d.families.slice();
  let sortCol = 'name', sortDir = 1;

  function render() {
    // Apply cross-chart filters
    let filtered = families;
    const af = analyticsFilter;
    if (af.archetype) filtered = filtered.filter(f => f.archetype === af.archetype);
    if (af.family) filtered = filtered.filter(f => f.name === af.family);

    filtered.sort((a, b) => {
      const statusOrder = {published:0, confirmed:1, pending_re:2, retracted:3};
      if (sortCol === 'status') {
        return ((statusOrder[a.status]||9) - (statusOrder[b.status]||9)) * sortDir;
      }
      let av = a[sortCol] ?? '', bv = b[sortCol] ?? '';
      return typeof av === 'number' ? (av - bv) * sortDir : String(av).localeCompare(String(bv)) * sortDir;
    });

    const filterNote = (af.archetype || af.family || af.platform)
      ? `<div style="color:var(--accent);font-size:10px;margin-bottom:6px">Filtered: ${[af.archetype, af.family, af.platform].filter(Boolean).join(' + ')} (${filtered.length}/${families.length})</div>`
      : '';

    document.getElementById('pipeline-table').innerHTML = filterNote + `
    <table>
      <thead><tr>
        <th class="pt-th" data-col="name">Family</th>
        <th class="pt-th" data-col="status">Status</th>
        <th class="pt-th" data-col="archetype">Archetype</th>
        <th class="pt-th" data-col="earliest_seen">First Seen</th>
        <th class="pt-th" data-col="seeds" style="text-align:right">Seeds</th>
        <th class="pt-th" data-col="t3_hits" style="text-align:right">T3 Hits</th>
        <th>Flags</th>
      </tr></thead>
      <tbody>${filtered.map(f => {
        const nameCls = f.status === 'retracted' ? ' class="retracted-name"' : '';
        const dateStr = f.earliest_seen ? f.earliest_seen.substring(0, 10) : '—';
        return `<tr class="pipeline-row" data-family="${esc(f.name)}">
          <td${nameCls}>${esc(f.name)}</td>
          <td><span class="status-pill status-${f.status}">${f.status.replace('_',' ')}</span></td>
          <td style="color:var(--text-dim)">${f.archetype || '—'}</td>
          <td style="color:var(--text-dim);font-size:10px">${dateStr}</td>
          <td style="text-align:right">${f.seeds || '—'}</td>
          <td style="text-align:right">${f.t3_hits || '—'}</td>
          <td>${f.is_gray ? '<span style="color:#efb84f;font-size:9px;font-weight:600">GRAY</span>' : ''}</td>
        </tr>`;
      }).join('')}</tbody>
    </table>`;

    document.querySelectorAll('#pipeline-table .pt-th').forEach(th => {
      th.addEventListener('click', () => {
        if (sortCol === th.dataset.col) sortDir *= -1;
        else { sortCol = th.dataset.col; sortDir = 1; }
        render();
      });
    });

    // Click family row → jump to graph node
    document.querySelectorAll('#pipeline-table .pipeline-row').forEach(row => {
      row.style.cursor = 'pointer';
      row.addEventListener('click', () => {
        const fam = row.dataset.family;
        if (fam) {
          analyticsFilter.family = fam;
          document.getElementById('pipeline-filter-badge').classList.add('visible');
          render();
        }
      });
    });
  }
  render();
}

document.getElementById('btn-3d').addEventListener('click', () => {
  is3d = !is3d;
  const btn = document.getElementById('btn-3d');
  btn.textContent = is3d ? '2D' : '3D';
  btn.classList.toggle('active', is3d);
  if (is3d) {
    if (!graph3d) initGraph3d();
    else {
      document.getElementById('graph-3d').style.display = 'block';
      document.getElementById('graph-canvas').style.display = 'none';
      compute3dFamilyCentroids();
      start3dLabelLoop();
      applyFilter();
    }
  } else {
    document.getElementById('graph-3d').style.display = 'none';
    document.getElementById('graph-3d-labels').style.display = 'none';
    document.getElementById('graph-canvas').style.display = 'block';
    applyFilter();
  }
});

document.getElementById('search').addEventListener('input', e => {
  const q = e.target.value.trim().toLowerCase();
  if (!q) { clearHighlight(); return; }
  highlightNodes.clear();
  highlightLinks.clear();
  gData.nodes.forEach(n => {
    const hay = [n.id, n.label, n.family, n.sha256].filter(Boolean).join(' ').toLowerCase();
    if (hay.includes(q)) highlightNodes.add(n.id);
  });
  gData.links.forEach(l => {
    const sid = typeof l.source === 'object' ? l.source.id : l.source;
    const tid = typeof l.target === 'object' ? l.target.id : l.target;
    if (highlightNodes.has(sid) && highlightNodes.has(tid)) highlightLinks.add(l);
  });
  refreshGraphAccessors();
});

// ── Rules section ─────────────────────────────────────────────────────────────
document.getElementById('rules-toggle').addEventListener('click', () => {
  const body = document.getElementById('rules-body');
  const ch   = document.getElementById('rules-chevron');
  const open = body.style.display !== 'none';
  body.style.display = open ? 'none' : 'block';
  ch.classList.toggle('open', !open);
  if (!open && !rulesLoaded) loadRulesList();
});

function loadRulesList() {
  rulesLoaded = true;
  const div = document.getElementById('rules-list');
  div.innerHTML = '<div style="padding:6px 16px;color:var(--text-dim);font-size:11px">Loading…</div>';
  fetch('/api/rules').then(r => r.json()).then(data => {
    const rules = data.rules || [];
    const tierOrder = { T1: 0, T2: 1, T3: 2 };
    rules.sort((a,b) => (tierOrder[a.tier]||9) - (tierOrder[b.tier]||9));
    const grouped = { T1: [], T2: [], T3: [] };
    rules.forEach(r => { (grouped[r.tier] = grouped[r.tier] || []).push(r); });
    let html = '';
    for (const tier of ['T1', 'T2', 'T3']) {
      const items = grouped[tier] || [];
      if (!items.length) continue;
      html += `<div class="rule-tier-header">${tier} <span style="color:var(--text-dim)">(${items.length})</span></div>`;
      html += items.map(r => {
        const count = r.hit_count || 0;
        const badgeCls = count === 0 ? 'hit-badge zero' : r.tier === 'T3' ? 'hit-badge t3' : 'hit-badge';
        const shortName = r.name.replace(/^T[123]-/, '');
        const seedDot = r.seed_status === 'pass'
          ? `<span class="enabled-dot on" title="${r.seed_count} seed(s): all pass"></span>`
          : r.seed_status === 'fail'
          ? `<span class="enabled-dot" style="background:var(--danger)" title="Seeds: fail"></span>`
          : '';
        return `<div class="rule-item" data-name="${esc(r.name)}" title="${esc(r.description)}">
          <span class="pill pill-${r.tier.toLowerCase()}">${esc(r.tier)}</span>
          <span class="rname">${esc(shortName)}</span>${seedDot}
          <span class="${badgeCls}">${count}</span>
        </div>`;
      }).join('');
    }
    div.innerHTML = html;
    div.querySelectorAll('.rule-item').forEach(el => {
      el.addEventListener('click', () => setRuleFilter(el.dataset.name));
      el.addEventListener('dblclick', e => {
        e.stopPropagation();
        openModal(
          'YARA RULES — ' + el.dataset.name,
          'Editing full rules file · scroll position set to selected rule',
          '/api/rules',
          'rule ' + el.dataset.name,
          data.content
        );
      });
    });
  });
}

// ── Providers section ─────────────────────────────────────────────────────────
document.getElementById('providers-toggle').addEventListener('click', () => {
  const body = document.getElementById('providers-body');
  const ch   = document.getElementById('providers-chevron');
  const open = body.style.display !== 'none';
  body.style.display = open ? 'none' : 'block';
  ch.classList.toggle('open', !open);
  if (!open && !providersLoaded) loadProvidersList();
});

function loadProvidersList() {
  providersLoaded = true;
  const div = document.getElementById('providers-list');

  // Build provider stats from graph data (no fetch needed)
  const provNodes = {};
  for (const n of gData.nodes) {
    if (n.type === 'provider') provNodes[n.id] = n.label || n.id.replace('provider:','');
  }
  const sorted = Object.entries(providerSamples)
    .map(([id, sids]) => ({ id, label: provNodes[id] || id.replace('provider:',''), count: sids.size }))
    .sort((a,b) => b.count - a.count);

  if (!sorted.length) {
    div.innerHTML = '<div style="padding:6px 16px;color:var(--text-dim);font-size:11px">No provider data in corpus</div>';
    return;
  }

  div.innerHTML = sorted.map(p =>
    `<div class="provider-item" data-prov-id="${esc(p.id)}">
       <span class="enabled-dot on"></span>
       <span class="pname">${esc(p.label)}</span>
       <span class="hit-badge prov">${p.count}</span>
     </div>`
  ).join('');

  div.querySelectorAll('.provider-item').forEach(el => {
    el.addEventListener('click', () => setProviderFilter(el.dataset.provId));
  });
}

// ── Filters editor section ────────────────────────────────────────────────────
document.getElementById('filters-toggle').addEventListener('click', () => {
  const body = document.getElementById('filters-body');
  const ch   = document.getElementById('filters-chevron');
  const open = body.style.display !== 'none';
  body.style.display = open ? 'none' : 'block';
  ch.classList.toggle('open', !open);
  if (!open && !filtersLoaded) loadFiltersList();
});

function loadFiltersList() {
  filtersLoaded = true;
  const div = document.getElementById('filters-list');
  div.innerHTML = '<div style="padding:6px 16px;color:var(--text-dim);font-size:11px">Loading…</div>';
  fetch('/api/filters').then(r => r.json()).then(data => {
    const filters = data.filters || [];
    div.innerHTML = filters.map(f =>
      `<div class="filter-item" data-slug="${esc(f.slug)}">
         <span class="enabled-dot ${f.enabled ? 'on' : 'off'}" title="${f.enabled ? 'enabled' : 'disabled'}"></span>
         <span class="fname" title="${esc(f.description)}">${esc(f.name)}</span>
       </div>`
    ).join('');
    div.querySelectorAll('.filter-item').forEach(el => {
      el.addEventListener('click', () => {
        openModal(
          'ACQ FILTERS — ' + el.dataset.slug,
          'Editing full filters file · scroll position set to selected filter',
          '/api/filters',
          'slug: ' + el.dataset.slug,
          data.content
        );
      });
    });
  });
}

// ── Editor modal ──────────────────────────────────────────────────────────────
function openModal(title, subtitle, postUrl, scrollTarget, content) {
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-subtitle').textContent = subtitle;
  document.getElementById('modal-textarea').value = content;
  document.getElementById('modal-status').textContent = '';
  modalPostUrl = postUrl;
  modalScrollTarget = scrollTarget;
  document.getElementById('editor-modal').classList.add('open');
  setTimeout(() => {
    const ta = document.getElementById('modal-textarea');
    const idx = content.indexOf(scrollTarget);
    if (idx >= 0) {
      ta.setSelectionRange(idx, idx + scrollTarget.length);
      ta.focus();
      const linesBefore = content.slice(0, idx).split('\n').length;
      const lineHeight = 18;
      ta.scrollTop = Math.max(0, (linesBefore - 4) * lineHeight);
    }
  }, 30);
}

document.getElementById('modal-cancel').addEventListener('click', () => {
  document.getElementById('editor-modal').classList.remove('open');
});

document.getElementById('editor-modal').addEventListener('click', e => {
  if (e.target === document.getElementById('editor-modal'))
    document.getElementById('editor-modal').classList.remove('open');
});

document.getElementById('modal-save').addEventListener('click', () => {
  const content = document.getElementById('modal-textarea').value;
  const status  = document.getElementById('modal-status');
  status.textContent = 'Saving…';
  fetch(modalPostUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content }),
  })
  .then(r => r.json())
  .then(data => {
    if (data.ok) {
      document.getElementById('editor-modal').classList.remove('open');
      showToast('Saved to disk', false);
      rulesLoaded = false;
      filtersLoaded = false;
      if (modalPostUrl === '/api/rules'   && document.getElementById('rules-body').style.display !== 'none')   loadRulesList();
      if (modalPostUrl === '/api/filters' && document.getElementById('filters-body').style.display !== 'none') loadFiltersList();
    } else {
      status.textContent = 'Error: ' + (data.error || 'unknown');
      showToast('Save failed: ' + (data.error || 'unknown'), true);
    }
  })
  .catch(e => {
    status.textContent = 'Error: ' + e;
    showToast('Save failed', true);
  });
});

// ── Frontier Progression charts ───────────────────────────────────────────────
function renderFrontier(data) {
  Object.values(frontierCharts).forEach(c => { if (c && c.destroy) c.destroy(); });
  frontierCharts = {};
  renderDensityChart(data.archetype_density);
  renderVelocityChart(data.variant_velocity);
  renderProviderDiversityChart(data.provider_diversity);
  renderA7Ladder(data.a7_ladder);
}

function renderDensityChart(d) {
  if (!d) return;
  const ctx = document.getElementById('chart-density');
  // d = {archetypes: [{id, families: [{name, first_confirmed}]}]}
  // Build a timeline: each family is a point on its archetype's row
  const archetypes = d.archetypes.filter(a => a.families.length > 0);
  const datasets = archetypes.map(a => ({
    label: a.id,
    data: a.families.map(f => ({ x: f.first_confirmed ? new Date(f.first_confirmed).getTime() : null, y: a.id, family: f.name })).filter(p => p.x),
    backgroundColor: a.color || '#4f8ef7',
    pointRadius: 6,
    pointHoverRadius: 9,
    showLine: false,
  }));
  frontierCharts.density = new Chart(ctx, {
    type: 'scatter',
    data: { datasets },
    options: {
      responsive: true,
      indexAxis: 'y',
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => items[0]?.raw?.family || '',
            label: (item) => {
              const d = item.raw;
              return `${new Date(d.x).toISOString().split('T')[0]} — ${item.dataset.label}`;
            }
          }
        },
      },
      scales: {
        x: { type: 'time', time: { unit: 'month' }, grid: { color: '#1a1e28' }, title: { display: true, text: 'First Confirmed', color: '#5a6070' } },
        y: { type: 'category', labels: archetypes.map(a => a.id), grid: { color: '#1a1e28' } },
      }
    }
  });
}

function renderVelocityChart(d) {
  if (!d) return;
  const ctx = document.getElementById('chart-velocity');
  // d = {months: [...], archetypes: [{id, color, counts: [...]}]}
  const datasets = d.archetypes.map(a => ({
    label: a.id,
    data: a.counts,
    borderColor: a.color,
    backgroundColor: 'transparent',
    tension: 0.3,
    pointRadius: 2,
    borderWidth: 2,
  }));
  frontierCharts.velocity = new Chart(ctx, {
    type: 'line',
    data: { labels: d.months, datasets },
    options: {
      responsive: true,
      plugins: { legend: { position: 'top', labels: { boxWidth: 10, padding: 8, font: { size: 10 } } } },
      scales: {
        x: { grid: { display: false }, ticks: { maxTicksLimit: 10 } },
        y: { grid: { color: '#1a1e28' }, beginAtZero: true, title: { display: true, text: 'Cumulative Samples', color: '#5a6070' } },
      }
    }
  });
}

function renderProviderDiversityChart(d) {
  if (!d) return;
  const ctx = document.getElementById('chart-provider-diversity');
  // d = {providers: [...], archetypes: [{id, color, counts: [...]}]}
  const datasets = d.archetypes.map(a => ({
    label: a.id,
    data: a.counts,
    backgroundColor: a.color,
  }));
  frontierCharts.providerDiv = new Chart(ctx, {
    type: 'bar',
    data: { labels: d.providers, datasets },
    options: {
      responsive: true,
      plugins: { legend: { position: 'top', labels: { boxWidth: 10, padding: 8, font: { size: 10 } } } },
      scales: {
        x: { grid: { display: false }, stacked: true },
        y: { grid: { color: '#1a1e28' }, beginAtZero: true, stacked: true },
      }
    }
  });
}

function renderA7Ladder(d) {
  if (!d) return;
  const el = document.getElementById('a7-ladder');
  // d = {levels: [{level, label, description}], families: [{name, color, level, providers, key_custody, lm_purpose, gray, mode}]}
  const modeColors = { directive: '#ef8c4f', generative: '#4fa0ef' };
  const modeBg    = { directive: '#3a2010', generative: '#101a3a' };
  let html = '<div style="font-size:10px;color:var(--text-dim);margin-bottom:10px;line-height:1.7">';
  html += '<span style="background:#3a2010;color:#ef8c4f;border:1px solid #ef8c4f;border-radius:3px;padding:1px 5px;font-size:9px;margin-right:6px">DIRECTIVE</span>';
  html += 'LLM selects and sequences tools — disrupt the LLM channel to paralyze the engagement.&nbsp;&nbsp;';
  html += '<span style="background:#101a3a;color:#4fa0ef;border:1px solid #4fa0ef;border-radius:3px;padding:1px 5px;font-size:9px;margin-right:6px">GENERATIVE</span>';
  html += 'LLM generates content or code — detect credential theft and provider API abuse.';
  html += '</div>';
  html += '<table style="width:100%;border-collapse:collapse;font-size:11px">';
  html += '<tr style="border-bottom:1px solid var(--border)">';
  html += '<th style="text-align:left;padding:6px 8px;color:var(--text-dim);width:110px">Family</th>';
  html += '<th style="text-align:left;padding:6px 8px;color:var(--text-dim);width:80px">Mode</th>';
  d.levels.forEach(l => {
    html += `<th style="text-align:center;padding:6px 4px;color:var(--text-dim);font-size:9px;max-width:90px" title="${l.description}">${l.label}</th>`;
  });
  html += '<th style="text-align:left;padding:6px 8px;color:var(--text-dim)">Key Custody</th>';
  html += '<th style="text-align:left;padding:6px 8px;color:var(--text-dim)">LLM Purpose</th>';
  html += '</tr>';
  d.families.forEach(f => {
    const mc = modeColors[f.mode] || '#888';
    const mb = modeBg[f.mode]    || '#222';
    const ml = f.mode === 'directive' ? 'DIRECTIVE' : 'GENERATIVE';
    html += `<tr style="border-bottom:1px solid var(--border)">`;
    html += `<td style="padding:6px 8px;color:${f.color};font-weight:600">${f.name}${f.gray ? ' <span style="color:var(--text-dim);font-weight:400;font-size:9px">GRAY</span>' : ''}</td>`;
    html += `<td style="padding:6px 8px"><span style="background:${mb};color:${mc};border:1px solid ${mc};border-radius:3px;padding:1px 4px;font-size:8px;letter-spacing:0.03em">${ml}</span></td>`;
    d.levels.forEach(l => {
      const reached = f.level >= l.level;
      html += `<td style="text-align:center;padding:6px 4px"><span style="display:inline-block;width:12px;height:12px;border-radius:50%;background:${reached ? f.color : 'var(--surface2)'};border:1px solid ${reached ? f.color : 'var(--border)'};opacity:${reached ? 1 : 0.3}"></span></td>`;
    });
    html += `<td style="padding:6px 8px;color:var(--text-dim);font-size:10px">${f.key_custody}</td>`;
    html += `<td style="padding:6px 8px;color:var(--text-dim);font-size:10px">${f.lm_purpose}</td>`;
    html += '</tr>';
  });
  html += '</table>';
  el.innerHTML = html;
}

// ── Toast ─────────────────────────────────────────────────────────────────────
let toastTimer = null;
function showToast(msg, isError) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.toggle('error', isError);
  t.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('visible'), 2500);
}

// ── Stats ─────────────────────────────────────────────────────────────────────
function updateStats() {
  document.getElementById('stat-samples').textContent  = gData.nodes.filter(n => n.type === 'sample').length;
  document.getElementById('stat-families').textContent = Object.keys(familyColorMap).length;
  document.getElementById('stat-rules').textContent    = gData.nodes.filter(n => n.type === 'yara_rule').length;
  document.getElementById('stat-edges').textContent    = gData.links.length;
}

function updateNodeCount(data) {
  const el = document.getElementById('node-count');
  const empty = data.nodes.length === 0;
  el.textContent = empty ? 'No matching nodes' : `${data.nodes.length} nodes · ${data.links.length} edges`;
  el.style.color = empty ? 'var(--warn)' : '';
  syncGraphOverlayClearance();
}

function syncGraphOverlayClearance() {
  const graphWrap = document.getElementById('graph-wrap');
  const toolbar = document.getElementById('toolbar');
  if (!graphWrap || !toolbar || getComputedStyle(toolbar).display === 'none') {
    graphWrap?.style.removeProperty('--toolbar-clearance');
    return;
  }
  const toolbarRect = toolbar.getBoundingClientRect();
  const reportPanel = document.getElementById('family-report-panel');
  const reportWidth = reportPanel?.getBoundingClientRect().width || 0;
  const toolbarRight = graphWrap.classList.contains('report-open')
    ? reportWidth + 14
    : 14;
  const clearance = Math.max(12, Math.ceil(toolbarRight + toolbarRect.width + 8));
  graphWrap.style.setProperty('--toolbar-clearance', `${clearance}px`);
}

const graphOverlayObserver = typeof ResizeObserver === 'function'
  ? new ResizeObserver(syncGraphOverlayClearance)
  : null;
if (graphOverlayObserver) {
  graphOverlayObserver.observe(document.getElementById('graph-wrap'));
  graphOverlayObserver.observe(document.getElementById('toolbar'));
}
syncGraphOverlayClearance();

// ── Detail panel ──────────────────────────────────────────────────────────────
function setDetailOpen(open) {
  document.getElementById('detail-panel').classList.toggle('open', open);
  document.getElementById('graph-wrap').classList.toggle('detail-open', open);
}

function centerOnNode(node) {
  const panelW = 340;
  if (is3d) {
    if (!graph3d) return;
    const cam = graph3d.cameraPosition();
    const dist = Math.sqrt(cam.x**2 + cam.y**2 + cam.z**2) || 600;
    graph3d.cameraPosition(
      { x: node.x, y: node.y, z: node.z + dist },
      node,
      800
    );
  } else {
    if (!graph2d) return;
    const zoom = graph2d.zoom();
    const offsetGU = (panelW / 2) / zoom;
    graph2d.centerAt(node.x - offsetGU, node.y, 600);
  }
}

function renderDetailPlaceholder() {
  document.getElementById('detail').innerHTML = '';
  setDetailOpen(false);
}

function renderDetail(node) {
  if (node.type === 'sample') {
    const sha = node.sha256 || node.id.replace('sample:', '');
    fetch(`/api/sample/${sha}`).then(r => r.json()).then(renderSampleDetail);
  } else {
    renderNodeDetail(node);
  }
}

function renderSampleDetail(d) {
  const det = d.detections || 0;
  const detClass = det >= 30 ? 'det-high' : det >= 10 ? 'det-med' : 'det-low';
  const family = d.family;

  let html = `
  <div class="detail-section">
    <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;">
      <span class="det-count ${detClass}">${det}</span>
      <div>
        <div style="font-size:11px;color:var(--text-dim)">detections</div>
        ${family ? `<div class="family-badge">${esc(family)}</div>` : ''}
      </div>
    </div>
    <div class="kv-grid">
      <span class="kv-k">SHA256</span><span class="kv-v" style="font-size:10px">${esc(d.sha256)}</span>
      ${d.name ? `<span class="kv-k">Name</span><span class="kv-v">${esc(d.name)}</span>` : ''}
      ${d.file_type ? `<span class="kv-k">Type</span><span class="kv-v">${esc(d.file_type)}</span>` : ''}
      ${d.first_seen ? `<span class="kv-k">First seen</span><span class="kv-v">${d.first_seen.slice(0,10)}</span>` : ''}
    </div>
  </div>`;

  if (d.tags && d.tags.length)
    html += `<div class="detail-section"><h3>Tags</h3>${d.tags.map(t => { const st=tagColor(t); return `<span class="tag" style="color:${st.color};border-color:${st.borderColor};background:${st.background}">${esc(t)}</span>`; }).join('')}</div>`;

  if (d.rule_matches && d.rule_matches.length) {
    const sorted = [...d.rule_matches].sort((a,b) => (b.tier||'').localeCompare(a.tier||''));
    html += `<div class="detail-section"><h3>Rule Hits (${sorted.length})</h3>`;
    sorted.forEach(m => {
      const cls = m.tier === 'T3' ? 'pill-t3' : m.tier === 'T2' ? 'pill-t2' : 'pill-t1';
      html += `<span class="pill ${cls}" style="cursor:pointer" onclick="setRuleFilter('${esc(m.rule_name)}')">${esc(m.rule_name)}</span>`;
    });
    html += `</div>`;
  }

  if (d.provider_references && d.provider_references.length) {
    html += `<div class="detail-section"><h3>Providers</h3>`;
    d.provider_references.forEach(p => {
      const provId = 'provider:' + p;
      html += `<span class="tag" style="border-color:var(--warn);color:var(--warn);cursor:pointer" onclick="setProviderFilter('${esc(provId)}')">${esc(p)}</span>`;
    });
    html += `</div>`;
  }

  if (d.telemetry) {
    const t = d.telemetry;
    html += `<div class="detail-section"><h3>Google Insights</h3><div class="kv-grid">`;
    if (t.organizations_count != null) html += `<span class="kv-k">Orgs impacted</span><span class="kv-v">${t.organizations_count}</span>`;
    if (t.first_seen_itw) html += `<span class="kv-k">First seen ITW</span><span class="kv-v">${esc(t.first_seen_itw)}</span>`;
    if (t.last_seen_itw) html += `<span class="kv-k">Last seen ITW</span><span class="kv-v">${esc(t.last_seen_itw)}</span>`;
    if (t.prevalence) html += `<span class="kv-k">Prevalence</span><span class="kv-v">${esc(t.prevalence)}</span>`;
    html += `</div>`;
    if (t.industries && Object.keys(t.industries).length) {
      html += `<div style="margin-top:6px"><span class="kv-k" style="display:block;margin-bottom:3px">Industries</span>`;
      Object.entries(t.industries).slice(0,8).forEach(([k,v]) => { html += `<span class="tag" style="border-color:var(--accent)">${esc(k)}: ${v}</span>`; });
      html += `</div>`;
    }
    if (t.regions && Object.keys(t.regions).length) {
      html += `<div style="margin-top:6px"><span class="kv-k" style="display:block;margin-bottom:3px">Regions</span>`;
      Object.entries(t.regions).slice(0,8).forEach(([k,v]) => { html += `<span class="tag" style="border-color:var(--success)">${esc(k)}: ${v}</span>`; });
      html += `</div>`;
    }
    html += `</div>`;
  }

  if (d.embedded_urls && d.embedded_urls.length) {
    html += `<div class="detail-section"><h3>Embedded URLs (${d.embedded_urls.length})</h3><div class="url-list">`;
    d.embedded_urls.slice(0,20).forEach(u => { html += `<div>${esc(u.id || u.url || JSON.stringify(u))}</div>`; });
    if (d.embedded_urls.length > 20) html += `<div style="color:var(--text-dim)">…and ${d.embedded_urls.length-20} more</div>`;
    html += `</div></div>`;
  }

  if (d.pe_info && d.pe_info.imphash) {
    html += `<div class="detail-section"><h3>PE</h3><div class="kv-grid">
      <span class="kv-k">imphash</span><span class="kv-v" style="font-size:10px">${esc(d.pe_info.imphash)}</span>
      ${d.pe_info.timestamp ? `<span class="kv-k">timestamp</span><span class="kv-v">${esc(d.pe_info.timestamp)}</span>` : ''}
    </div></div>`;
  }

  if (d.vt_url)
    html += `<div class="detail-section"><a href="${esc(d.vt_url)}" target="_blank" rel="noopener" class="btn" style="display:inline-block;text-decoration:none;font-size:11px;padding:5px 12px;">Open in VirusTotal ↗</a></div>`;

  if (d.raw_json) {
    let pretty = d.raw_json;
    try { pretty = JSON.stringify(JSON.parse(d.raw_json), null, 2); } catch(e) {}
    html += `<details class="detail-section">
      <summary>Raw JSON</summary>
      <pre class="raw-json-pre">${esc(pretty)}</pre>
    </details>`;
  }

  document.getElementById('detail').innerHTML = html;
  setDetailOpen(true);
}

function renderNodeDetail(node) {
  const typeLabel = node.type.replace(/_/g,' ').toUpperCase();
  let html = `<div class="detail-section"><h3>${typeLabel}</h3><div class="kv-grid">
    <span class="kv-k">Label</span><span class="kv-v">${esc(node.label || node.id)}</span>
    <span class="kv-k">ID</span><span class="kv-v" style="font-size:10px">${esc(node.id)}</span>`;
  if (node.tier)        html += `<span class="kv-k">Tier</span><span class="kv-v">${esc(node.tier)}</span>`;
  if (node.confidence)  html += `<span class="kv-k">Confidence</span><span class="kv-v">${esc(node.confidence)}</span>`;
  if (node.slug)        html += `<span class="kv-k">Slug</span><span class="kv-v">${esc(node.slug)}</span>`;
  if (node.full)        html += `<span class="kv-k">Full</span><span class="kv-v" style="font-size:10px">${esc(node.full)}</span>`;
  if (node.framework)   html += `<span class="kv-k">Framework</span><span class="kv-v" style="color:var(--accent)">${esc(node.framework)}</span>`;
  if (node.fw_evidence) html += `<span class="kv-k">Evidence</span><span class="kv-v" style="font-size:10px;color:var(--text-dim)">${esc(node.fw_evidence)}</span>`;

  // Hit count for rule nodes
  if (node.type === 'yara_rule') {
    const hits = (ruleHitSamples[node.id] || new Set()).size;
    html += `<span class="kv-k">Hits</span><span class="kv-v">${hits} samples</span>`;
  }
  // Sample count for provider nodes
  if (node.type === 'provider') {
    const hits = (providerSamples[node.id] || new Set()).size;
    html += `<span class="kv-k">Samples</span><span class="kv-v">${hits}</span>`;
  }
  // Corpus frequency for submitter nodes
  if (node.type === 'submitter') {
    const cnt = node.corpus_sample_count || 1;
    let signal;
    if      (cnt === 1)  signal = 'rare — strong attribution signal';
    else if (cnt <= 3)   signal = 'uncommon — moderate attribution signal';
    else if (cnt <= 10)  signal = 'common — weak attribution signal';
    else                 signal = 'high-volume — not meaningful for attribution';
    html += `<span class="kv-k">Corpus samples</span><span class="kv-v">${cnt} — ${signal}</span>`;
  }

  html += `</div>`;

  // Quick-filter button for rule/provider nodes
  if (node.type === 'yara_rule') {
    html += `<button class="btn" style="margin-top:8px;width:100%" onclick="setRuleFilter('${esc(node.id.replace('rule:',''))}')">Filter to this rule</button>`;
  }
  if (node.type === 'provider') {
    html += `<button class="btn" style="margin-top:8px;width:100%" onclick="setProviderFilter('${esc(node.id)}')">Filter to this provider</button>`;
  }
  if (node.type === 'submitter') {
    html += `<button class="btn" style="margin-top:8px;width:100%"
      onclick="document.getElementById('submitter-max').value=1;submitterMaxCount=1;applyFilter()">
      Show only rare submitters (≤1)
    </button>`;
  }

  html += `</div>`;
  document.getElementById('detail').innerHTML = html;
  setDetailOpen(true);
}

function esc(s) {
  if (s == null) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ── Detail panel close ────────────────────────────────────────────────────────
document.getElementById('detail-close').addEventListener('click', () => clearHighlight());

// ── Family report panel controls ─────────────────────────────────────────────
document.getElementById('family-report-close').addEventListener('click', () => setFamilyFilter(null));
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && isDemoMode) document.getElementById('btn-demo').click();
  else if (e.key === 'Escape' && reportPanelOpen) setFamilyFilter(null);
  else if (e.key === 'Escape' && selectedNode) clearHighlight();
});

// ── Resize ────────────────────────────────────────────────────────────────────
// Save and restore viewport so the D3 zoom transform (stored in absolute pixels)
// doesn't shift visually after the canvas is resized.
window.addEventListener('resize', () => {
  const w = document.getElementById('graph-wrap').clientWidth;
  const h = document.getElementById('graph-wrap').clientHeight;
  if (graph2d) {
    const zk = graph2d.zoom();
    const zc = graph2d.centerAt();
    graph2d.width(w).height(h);
    requestAnimationFrame(() => { graph2d.centerAt(zc.x, zc.y, 0); graph2d.zoom(zk, 0); });
  }
  if (graph3d) graph3d.width(w).height(h);
});
</script>
</body>
</html>
"""
