// Accesso con password e lettura dei file cifrati (AES-GCM, chiave derivata con PBKDF2). Nessun dato e' leggibile senza password.
const PDC = (() => {
  let chiave = null, indice = null;
  async function deriva(pw) {
    const sale = await (await fetch('d/sale.bin', { cache: 'no-store' })).arrayBuffer();
    const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: sale, iterations: 600000, hash: 'SHA-256' }, km, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }
  async function decifra(url, avanzamento) {
    const r = await fetch(url, url.endsWith('indice.bin') ? { cache: 'no-store' } : undefined);
    if (!r.ok) throw new Error('File non trovato: ' + url);
    let buf;
    const tot = +r.headers.get('content-length') || 0;
    if (avanzamento && r.body && tot) {
      const rd = r.body.getReader(); const parti = []; let n = 0;
      for (;;) { const { done, value } = await rd.read(); if (done) break; parti.push(value); n += value.length; avanzamento(n / tot); }
      buf = new Uint8Array(n); let o = 0; for (const p of parti) { buf.set(p, o); o += p.length; }
    } else buf = new Uint8Array(await r.arrayBuffer());
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, chiave, buf.slice(12));
  }
  async function prova(pw) {
    chiave = await deriva(pw);
    try { indice = JSON.parse(new TextDecoder().decode(await decifra('d/indice.bin'))); sessionStorage.setItem('pdc', pw); return true; }
    catch (e) { chiave = null; return false; }
  }
  // Mostra la richiesta di password (se serve) e restituisce l'indice dei file
  async function accesso() {
    if (indice) return indice;          // gia' entrato in questa pagina: non ricalcola la chiave
    if (!window.isSecureContext || !crypto.subtle) throw new Error('Serve una connessione https');
    const salvata = sessionStorage.getItem('pdc');
    if (salvata && await prova(salvata)) return indice;
    return new Promise(ok => {
      const v = document.createElement('div'); v.className = 'pdc-velo';
      v.innerHTML = '<form class="pdc-accesso"><h1>Elaborati per permesso di costruire</h1><p>Area riservata. Inserisci la password.</p>' +
        '<input type="password" autocomplete="current-password" placeholder="Password" aria-label="Password" required><button type="submit">Entra</button><div class="pdc-err" role="alert"></div></form>';
      document.body.appendChild(v); const f = v.querySelector('form'), inp = v.querySelector('input'), err = v.querySelector('.pdc-err'); inp.focus();
      f.addEventListener('submit', async e => {
        e.preventDefault(); err.textContent = 'Verifica...'; f.querySelector('button').disabled = true;
        if (await prova(inp.value)) { v.remove(); ok(indice); }
        else { err.textContent = 'Password non corretta.'; f.querySelector('button').disabled = false; inp.select(); }
      });
    });
  }
  async function blob(voce, campo = 'file', avanzamento) { return new Blob([await decifra(voce[campo], avanzamento)], { type: campo === 'file' ? voce.mime : 'image/jpeg' }); }
  function esci() { sessionStorage.removeItem('pdc'); location.href = 'index.html'; }
  function salva(b, nome) { const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = nome; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000); }
  // decompressione zlib: DecompressionStream se il browser lo ha, altrimenti una libreria (browser vecchi / browser dei telefoni)
  async function scompatta(buf) {
    if (typeof DecompressionStream === 'function') {
      try { return new Uint8Array(await new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('deflate'))).arrayBuffer()); } catch (e) { }
    }
    const { unzlibSync } = await import('https://cdn.jsdelivr.net/npm/fflate@0.8.2/esm/browser.js');
    return unzlibSync(new Uint8Array(buf));
  }
  // dati del dispositivo, da mostrare insieme a un errore
  function dispositivo() {
    let gpu = 'WebGL 2 assente';
    try { const g = document.createElement('canvas').getContext('webgl2'); if (g) { const e = g.getExtension('WEBGL_debug_renderer_info'); gpu = e ? g.getParameter(e.UNMASKED_RENDERER_WEBGL) : g.getParameter(g.RENDERER); } } catch (e) { }
    return navigator.userAgent + ' | ' + gpu + ' | schermo ' + screen.width + 'x' + screen.height + ' x' + devicePixelRatio;
  }
  // qualsiasi errore non gestito compare a schermo (sui telefoni non c'e' la console)
  function mostraErrore(msg) {
    let b = document.getElementById('pdc-errore');
    if (!b) { b = document.createElement('div'); b.id = 'pdc-errore'; b.style.cssText = 'position:fixed;left:8px;right:8px;bottom:8px;z-index:99;background:#fff3f0;color:#7a1c00;border:1px solid #d9805f;border-radius:8px;padding:10px 12px;font:13px/1.4 system-ui,sans-serif;max-height:45vh;overflow:auto;white-space:pre-wrap;word-break:break-word';
      b.innerHTML = '<b>Si è verificato un errore.</b> Fai uno screenshot di questo riquadro e mandalo a chi ti ha dato il link.\n<span></span>\n<small style="color:#777"></small>'; document.body.appendChild(b);
      b.querySelector('small').textContent = dispositivo(); }
    b.querySelector('span').textContent += '\n' + msg;
  }
  addEventListener('error', e => mostraErrore((e.message || 'errore') + (e.filename ? ' (' + e.filename.split('/').pop() + ':' + e.lineno + ')' : '')));
  addEventListener('unhandledrejection', e => mostraErrore('' + (e.reason && e.reason.message || e.reason)));
  return { accesso, decifra, blob, esci, salva, scompatta, mostraErrore };
})();
