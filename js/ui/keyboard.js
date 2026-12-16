(self.__vigiaParts = self.__vigiaParts || []).push('ui/keyboard@v224');
/* Enviar con Enter en modo escritorio (petición del usuario): fuera de los inputs de
   texto sencillos (número de teléfono, remitente, nombre de la app...), pulsar Enter no
   hacía nada — solo el clic en "Analizar X" funcionaba. En los campos de varias líneas
   (pegar varias URLs/IPs a la vez) el Enter normal sigue insertando un salto de línea como
   siempre — aquí solo se envía con Shift+Enter, igual que en la mayoría de cajas de chat,
   para no romper el caso de pegar/escribir varias líneas. Solo se activa con puntero fino
   (ratón/trackpad) vía "(pointer: fine)": en un dispositivo táctil el teclado virtual ya
   tiene su propia tecla de "ir"/"buscar", y aquí interceptar Enter no aportaría nada. */
const ENTER_SUBMIT_MAP = {
  'url-input':        {btn:'url-analyze-btn',    textarea:true},
  'ip-input':         {btn:'ip-analyze-btn',      textarea:true},
  'eml-text':         {btn:'eml-analyze-btn',     textarea:true},
  'sms-text':         {btn:'sms-analyze-btn',     textarea:true},
  'sms-sender':       {btn:'sms-analyze-btn',     textarea:false},
  'phone-input':      {btn:'phone-analyze-btn',   textarea:false},
  'sender-addr':      {btn:'sender-analyze-btn',  textarea:false},
  'app-name':         {btn:'app-analyze-btn',     textarea:false},
  'app-publisher':    {btn:'app-analyze-btn',     textarea:false},
  'app-id':           {btn:'app-analyze-btn',     textarea:false},
  'store-query':      {btn:'store-analyze-btn',   textarea:false},
  'netlog-appname':   {btn:'netlog-analyze-btn',  textarea:false},
  'netlog-owndomain': {btn:'netlog-analyze-btn',  textarea:false},
  'netlog-text':      {btn:'netlog-analyze-btn',  textarea:true},
};
document.addEventListener('keydown', (e)=>{
  if(e.key !== 'Enter') return;
  const cfg = ENTER_SUBMIT_MAP[e.target.id];
  if(!cfg) return;
  if(!window.matchMedia('(pointer: fine)').matches) return;
  // En un campo multilínea, Enter solo (sin Shift) sigue siendo un salto de línea normal;
  // Shift+Enter es lo que envía. En un campo de una sola línea, Enter siempre envía.
  if(cfg.textarea && !e.shiftKey) return;
  e.preventDefault();
  const btn = document.getElementById(cfg.btn);
  if(btn && !btn.disabled) btn.click();
});
