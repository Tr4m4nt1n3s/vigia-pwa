(self.__vigiaParts = self.__vigiaParts || []).push('ui/keyboard@v239');
/* v238 (opción C aprobada): en campos multilínea, Intro y Mayús+Intro insertan una línea; Ctrl+Intro (Windows/Linux) o
   ⌘+Intro (macOS) analiza. En campos de una línea, Intro analiza, también con Ctrl o ⌘.
   El atajo con modificador funciona con cualquier teclado físico (un teclado en pantalla no envía Ctrl ni ⌘). El Intro
   suelto exige que haya algún puntero fino (any-pointer), para no convertir la tecla «Ir» táctil en un análisis. */
const ENTER_SUBMIT_MAP = {
  'url-input':        {btn:'url-analyze-btn',    textarea:true},
  'ip-input':         {btn:'ip-analyze-btn',     textarea:true},
  'eml-text':         {btn:'eml-analyze-btn',    textarea:true},
  'sms-text':         {btn:'sms-analyze-btn',    textarea:true},
  'sms-sender':       {btn:'sms-analyze-btn',    textarea:false},
  'phone-input':      {btn:'phone-analyze-btn',  textarea:false},
  'sender-addr':      {btn:'sender-analyze-btn', textarea:false},
  'app-name':         {btn:'app-analyze-btn',    textarea:false},
  'app-publisher':    {btn:'app-analyze-btn',    textarea:false},
  'app-id':           {btn:'app-analyze-btn',    textarea:false},
  'store-query':      {btn:'store-analyze-btn',  textarea:false},
  'netlog-appname':   {btn:'netlog-analyze-btn', textarea:false},
  'netlog-owndomain': {btn:'netlog-analyze-btn', textarea:false},
  'netlog-text':      {btn:'netlog-analyze-btn', textarea:true},
};
const VG_MAC = /Mac|iPhone|iPad|iPod/.test((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '');
const vgLastRun = new Map();   // botón → {firma, temporizador}: evita dos análisis idénticos seguidos; se libera a los 800 ms
const vgSignature = btnId => JSON.stringify(Object.entries(ENTER_SUBMIT_MAP).filter(([, c]) => c.btn === btnId).map(([id]) => document.getElementById(id)?.value || ''));
function vgForget(btnId){
  const entry = vgLastRun.get(btnId); if(!entry) return;
  clearTimeout(entry.timer); vgLastRun.delete(btnId);
}
/* Limpiar el formulario libera al momento lo recordado. */
[...new Set(Object.values(ENTER_SUBMIT_MAP).map(c => c.btn))].forEach(btnId=>{
  document.getElementById(btnId.replace('-analyze-btn', '-clear-btn'))?.addEventListener('click', ()=>vgForget(btnId));
});
document.addEventListener('keydown', (e)=>{
  if(e.key !== 'Enter') return;
  const field = e.target, cfg = ENTER_SUBMIT_MAP[field.id];
  if(!cfg || e.defaultPrevented || e.repeat || e.isComposing || e.keyCode === 229 || e.altKey || e.shiftKey || (e.ctrlKey && e.metaKey)) return;
  const mod = e.ctrlKey || e.metaKey;
  if(cfg.textarea){ if(!(VG_MAC ? e.metaKey : e.ctrlKey)) return; }
  else if(!mod && !window.matchMedia('(any-pointer: fine)').matches) return;
  const btn = document.getElementById(cfg.btn), panel = field.closest('section.panel');
  if(!btn || (panel && !panel.classList.contains('active')) || !field.getClientRects().length || !btn.getClientRects().length) return;
  if([...document.querySelectorAll('[aria-modal="true"], dialog[open]')].some(d => d.getClientRects().length)) return;   // hay una confirmación pendiente
  e.preventDefault();
  if(btn.disabled || btn.getAttribute('aria-disabled') === 'true' || btn.getAttribute('aria-busy') === 'true') return;
  const signature = vgSignature(btn.id);
  if(vgLastRun.get(btn.id)?.signature === signature) return;
  vgForget(btn.id);   // anula el temporizador anterior para que no borre la entrada nueva
  const entry = { signature };
  entry.timer = setTimeout(()=>{ if(vgLastRun.get(btn.id) === entry) vgLastRun.delete(btn.id); }, 800);
  vgLastRun.set(btn.id, entry);
  btn.click();
});

/* Indicación visual discreta en los botones principales (solo con ratón y en ancho de escritorio, ver CSS). */
(function vgShortcutHints(){
  const done = new Set();
  Object.values(ENTER_SUBMIT_MAP).forEach(cfg=>{
    if(done.has(cfg.btn)) return;
    const btn = document.getElementById(cfg.btn); if(!btn) return;
    done.add(cfg.btn);
    const multi = Object.values(ENTER_SUBMIT_MAP).some(c => c.btn === cfg.btn && c.textarea);
    btn.setAttribute('aria-keyshortcuts', multi ? (VG_MAC ? 'Meta+Enter' : 'Control+Enter') : 'Enter');
    /* Propuesta B: teclas independientes; el retorno es un icono SVG, no el carácter. */
    const kbd = document.createElement('span'); kbd.className = 'vg-kbd'; kbd.setAttribute('aria-hidden', 'true');
    const RET = '<svg focusable="false"><use href="#icon-return"></use></svg>';
    kbd.innerHTML = (multi ? '<kbd>' + (VG_MAC ? '⌘' : 'Ctrl') + '</kbd><span class="vg-kbd-plus" aria-hidden="true">+</span>' : '') + '<kbd>' + RET + '</kbd>';
    btn.append(kbd);
    /* Si no cabe junto al texto, se oculta la indicación; nunca se reduce el texto ni el botón. */
    const fit = ()=>{
      btn.classList.remove('vg-kbd-off');
      if(!kbd.getClientRects().length) return;
      const b = btn.getBoundingClientRect(), k = kbd.getBoundingClientRect(), r = document.createRange();
      r.setStart(btn, 0); r.setEndBefore(kbd);
      const lines = new Set([...r.getClientRects()].filter(x => x.width > 1).map(x => Math.round((x.top + x.bottom) / 16)));
      if(btn.scrollWidth > btn.clientWidth + 1 || k.right > b.right - 4 || lines.size > 1) btn.classList.add('vg-kbd-off');
    };
    new ResizeObserver(fit).observe(btn);
    new MutationObserver(()=>{ if(!kbd.isConnected && !btn.getAttribute('aria-busy')) btn.append(kbd); }).observe(btn, { childList:true });
  });
})();
