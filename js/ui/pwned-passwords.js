(self.__vigiaParts = self.__vigiaParts || []).push('ui/pwned-passwords@v237');
/* =========================================================================================================================
   v230 — Pwned Passwords (Have I Been Pwned): comprobación OPCIONAL de una contraseña escrita por la persona.
   Función separada del análisis de mensajes (vive junto a «Proteger mis propias cuentas») y con su propio registro en el
   Centro de privacidad (proveedor `pwned_passwords`, permiso solo por consulta).

   Qué hace
   · La contraseña se escribe en un campo type=password y NO se consulta mientras se escribe: solo al pulsar «Comprobar».
   · La huella SHA-1 se calcula en el dispositivo (crypto.subtle). Solo los 5 primeros caracteres salen (API de rango,
     k-anonimato), con la cabecera «Add-Padding: true» para ocultar el tamaño de la respuesta. El resto de la huella se
     compara aquí. Las entradas de relleno (contador 0) se descartan.
   · Reutiliza fetchExternalText (solo HTTPS, sin credenciales ni redirecciones, tiempo y tamaño máximos, cancelación) y
     requestExternalConsent (diálogo + registro), con un texto genérico que nunca contiene el prefijo.

   Qué NO hace (a propósito)
   · No guarda nada: ni historial, ni informes, ni exportaciones, ni localStorage/sessionStorage, ni atributos del DOM.
     No llama a saveHistory / registerReport / noteCheck. La huella y el sufijo viven solo en variables locales de una
     función y no se escriben en ningún sitio.
   · No usa la clave de API de Have I Been Pwned (la API de contraseñas no la necesita) ni comprueba direcciones de correo.
   · No convierte un fallo en «no filtrada»: red, CORS, 429, respuesta vacía o mal formada = «no disponible».
   Limitación: JavaScript no permite borrar una cadena de la memoria; se descartan las referencias y el campo, nada más.

   v232 — B05 (ciclo de vida del campo), B06 (validación de la respuesta) y B07 (aislamiento compatible)
   · El campo se vacía y se vuelve a ocultar en cuanto se pulsa «Comprobar» (la huella ya no necesita el texto), y de nuevo al cancelar, borrar,
     borrar la sesión, salir del módulo o contraer la sección, ocultar o cerrar la página y tras un periodo de inactividad (PWN_TIMING.idleMs).
     El resultado visible también se retira con el reinicio. Cada reinicio sube una «generación»: una consulta de una generación anterior no pinta nada.
   · Una respuesta solo cuenta como evidencia si es completa y creíble (ver pwnParseRange); en cualquier otro caso: «Comprobación no disponible».
   · La petición va con cache:'no-store', sin credenciales, sin Referer y sin redirecciones. Un contexto dedicado (documento/iframe con su propia CSP) NO se ha
     implantado: exigiría trasladar el consentimiento y el registro del Centro de privacidad; la propuesta está en docs/V232_SEGURIDAD_CONTRASENAS_NAVEGACION_WEB.md.
   ========================================================================================================================= */
const PWN_API_BASE = 'https://api.pwnedpasswords.com/range/';
const PWN_MAX_PASSWORD_CHARS = 1024;
/* Límites de la petición y de credibilidad de la respuesta. Cada rango real de Pwned Passwords tiene cientos de entradas (el corpus tiene cientos de millones de
   huellas repartidas en 16^5 prefijos) y con «Add-Padding» el servicio lo completa hasta unos 800-1000 renglones. Los mínimos son COTAS CONSERVADORAS y heurísticas:
   por debajo, la respuesta no es evidencia suficiente ni para decir «no aparece». */
const PWN_LIMITS = Object.freeze({ timeoutMs: 15000, maxBytes: 512 * 1024, minLines: 500, minRealEntries: 250, maxLines: 4000 });
const PWN_TIMING = Object.freeze({ idleMs: 90 * 1000 });   // inactividad máxima con el campo o el resultado a la vista
const PWN_LINE_RE = /^([0-9A-Fa-f]{35}):([0-9]{1,12})$/;

/* SHA-1 en mayúsculas hexadecimales de la contraseña tal como se escribió (UTF-8, sin recortar ni normalizar). */
async function pwnSha1Hex(text){
  if(!(typeof crypto !== 'undefined' && crypto.subtle && typeof crypto.subtle.digest === 'function')) throw extError('no_crypto', 'Este navegador no ofrece cálculo de huellas (requiere https:// o localhost)');
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/* Pura: interpreta la respuesta del rango y la compara con el sufijo (35 caracteres) en local. Devuelve
   { state: 'found', count } | { state: 'not_found' } | { state: 'invalid', reason }.
   «invalid» (→ «No disponible») cuando la respuesta no es evidencia suficiente:
   · bad_input        entrada que no es texto o sufijo que no son 35 caracteres hexadecimales.
   · empty            vacía o solo espacios.
   · malformed_line   cualquier renglón que no sea EXACTAMENTE «35 hex:contador» (HTML de un portal, JSON, texto cortado a medias, BOM, renglón en blanco intermedio).
   · duplicate        el mismo sufijo dos veces: un rango real nunca lo repite.
   · too_many_lines   más renglones de los posibles (respuesta desproporcionada).
   · only_padding     ningún renglón con contador > 0: solo relleno de «Add-Padding».
   · insufficient     menos renglones o menos entradas reales de lo que tiene cualquier rango real (respuesta recortada, simulada o de otro servicio).
   Contador 0 = relleno aleatorio de «Add-Padding»: no cuenta como coincidencia. Ni la contraseña ni la huella se devuelven. */
function pwnParseRange(text, suffix){
  if(typeof text !== 'string' || typeof suffix !== 'string' || !/^[0-9A-F]{35}$/.test(suffix)) return { state: 'invalid', reason: 'bad_input' };
  const body = text.replace(/(?:\r?\n)+$/, '');   // solo se tolera el salto de línea final
  if(!body.trim()) return { state: 'invalid', reason: 'empty' };
  if(body.length > PWN_LIMITS.maxBytes) return { state: 'invalid', reason: 'too_many_lines' };
  const lines = body.split(/\r?\n/);
  if(lines.length > PWN_LIMITS.maxLines) return { state: 'invalid', reason: 'too_many_lines' };
  const seen = new Set(); let real = 0, count = 0;
  for(let i = 0; i < lines.length; i++){
    const m = PWN_LINE_RE.exec(lines[i]);
    if(!m) return { state: 'invalid', reason: 'malformed_line' };
    const suf = m[1].toUpperCase();
    if(seen.has(suf)) return { state: 'invalid', reason: 'duplicate' };
    seen.add(suf);
    const n = Number(m[2]);
    if(n > 0) real++;
    if(suf === suffix) count = n;
  }
  if(!real) return { state: 'invalid', reason: 'only_padding' };
  if(lines.length < PWN_LIMITS.minLines || real < PWN_LIMITS.minRealEntries) return { state: 'invalid', reason: 'insufficient' };
  return count > 0 ? { state: 'found', count } : { state: 'not_found' };
}

/* Orquestación. Devuelve { state: found|not_found|unavailable|not_sent|cancelled|empty|too_long, count?, code?, message? }.
   Nunca devuelve ni registra la contraseña, la huella ni el prefijo. */
let _pwnActiveOp = null;
async function pwnCheckPassword(password){
  if(typeof password !== 'string' || !password) return { state: 'empty' };
  if(password.length > PWN_MAX_PASSWORD_CHARS) return { state: 'too_long' };
  if(_pwnActiveOp){ try{ _pwnActiveOp.ctl.abort(); }catch(_){ /* nada */ } }   // v232: una consulta nueva cancela la anterior; nunca conviven dos
  const op = privOpBegin('Comprobar una contraseña (Pwned Passwords)');
  _pwnActiveOp = op;
  let full = null;
  try{
    full = await pwnSha1Hex(password);
    if(!privOpAlive(op)) return { state: 'cancelled', code: 'aborted' };   // v232: cancelada mientras se calculaba la huella: ni siquiera se pide permiso
    const suffix = full.slice(5);
    const text = await fetchExternalText(PWN_API_BASE + full.slice(0, 5), {
      op, headers: { 'Add-Padding': 'true' }, cache: 'no-store', maxBytes: PWN_LIMITS.maxBytes, timeoutMs: PWN_LIMITS.timeoutMs,
      statusHints: { 429: ' (demasiadas consultas: espera un momento)' },
      consent: { preview: '5 caracteres de una huella SHA-1 calculada en tu dispositivo (no se muestran ni se guardan)',
        warnings: ['La contraseña y el resto de la huella NO se envían: la comparación se hace en tu dispositivo.', 'No la escribas si crees que este dispositivo está comprometido.'] }
    });
    if(!privOpAlive(op)) return { state: 'cancelled', code: 'aborted' };
    const r = pwnParseRange(text, suffix);
    if(r.state === 'invalid') return { state: 'unavailable', code: 'bad_shape', reason: r.reason };   // evidencia insuficiente: nunca «no filtrada»
    return r;
  }catch(err){
    if(typeof isPrivacyBlockError === 'function' && isPrivacyBlockError(err)) return { state: (err.extCode === 'revoked' ? 'cancelled' : 'not_sent'), code: err.extCode, message: String(err.message || '') };
    if(err && err.extCode === 'aborted') return { state: 'cancelled', code: 'aborted' };
    return { state: 'unavailable', code: (err && err.extCode) || (err && err.name) || 'network', status: err && err.status };
  }finally{
    full = null; if(_pwnActiveOp === op) _pwnActiveOp = null; privOpEnd(op);
  }
}

/* Texto del resultado para la pantalla (sin HTML: se inserta con textContent). */
function pwnResultText(r){
  const fmt = n => Number(n).toLocaleString('es-ES');
  switch(r && r.state){
    case 'found': return { tone: 'bad', title: 'Esta contraseña aparece en filtraciones conocidas', body: 'Figura ' + fmt(r.count) + (r.count === 1 ? ' vez' : ' veces') + ' en las listas de Have I Been Pwned. No la uses y, si la tienes en alguna cuenta, cámbiala (también en cualquier otra donde la repitas) y activa la verificación en dos pasos.' };
    case 'not_found': return { tone: 'info', title: 'No aparece en las listas de filtraciones conocidas', body: 'Eso NO garantiza que sea segura: solo significa que no consta en esas listas. Mejor larga, única para cada cuenta y guardada en un gestor de contraseñas.' };
    case 'not_sent': return { tone: 'info', title: 'No se ha enviado nada', body: (r.message || 'Sin permiso para consultar') + '. Tu contraseña no ha salido del dispositivo.' };
    case 'cancelled': return { tone: 'info', title: 'Comprobación cancelada', body: 'No se ha mostrado ningún resultado.' };
    case 'empty': return { tone: 'info', title: 'Escribe la contraseña que quieres comprobar', body: '' };
    case 'too_long': return { tone: 'info', title: 'Contraseña demasiado larga para comprobarla', body: 'El máximo es de ' + PWN_MAX_PASSWORD_CHARS + ' caracteres.' };
    default: {
      let why = 'No se pudo completar la consulta (sin conexión, bloqueo del navegador, límite del servicio o respuesta no válida).';
      if(r && r.code === 'timeout') why = 'El servicio tardó demasiado en responder.';
      else if(r && r.code === 'http' && r.status === 429) why = 'El servicio ha limitado las peticiones (HTTP 429). Espera un momento y vuelve a intentarlo.';
      else if(r && r.code === 'bad_shape') why = 'La respuesta del servicio está vacía, incompleta o no tiene el formato esperado, así que no se puede concluir nada.';
      else if(r && r.code === 'no_crypto') why = 'Este navegador no puede calcular la huella aquí (necesita https:// o localhost).';
      return { tone: 'info', title: 'Comprobación no disponible', body: why + ' Eso NO significa que la contraseña no esté filtrada.' };
    }
  }
}

(function pwnInit(){
  const input = document.getElementById('pwn-input'), btn = document.getElementById('pwn-check-btn');
  if(!input || !btn) return;
  const clearBtn = document.getElementById('pwn-clear-btn'), show = document.getElementById('pwn-show'), out = document.getElementById('pwn-result');
  const block = document.getElementById('pwn-block'), details = document.getElementById('hibp-block');
  const render = r => {
    out.textContent = '';
    const t = pwnResultText(r); if(!t.title) return;
    const box = document.createElement('div'); box.className = 'result-block pwn-' + t.tone;
    const h = document.createElement('h3'); h.textContent = t.title; box.appendChild(h);
    if(t.body){ const p = document.createElement('p'); p.className = 'hint'; p.textContent = t.body; box.appendChild(p); }
    out.appendChild(box);
  };
  let gen = 0, busy = false, idleTimer = null;   // gen: «generación»; cualquier reinicio o consulta nueva la sube y descarta lo anterior
  const wipe = () => { input.value = ''; input.type = 'password'; if(show) show.checked = false; };
  const stopIdle = () => { if(idleTimer){ clearTimeout(idleTimer); idleTimer = null; } };
  const armIdle = () => { stopIdle(); if(busy || !(input.value || out.firstChild)) return; idleTimer = setTimeout(() => reset('idle'), PWN_TIMING.idleMs); };
  /* Reinicio único: cancela la consulta en curso (también si espera el permiso), descarta cualquier resultado tardío, vacía y oculta el campo y retira el resultado. */
  function reset(reason){
    gen++; busy = false; stopIdle();
    if(_pwnActiveOp){ try{ _pwnActiveOp.ctl.abort(); }catch(_){ /* nada */ } }
    wipe(); out.textContent = ''; btn.disabled = false;
    return reason;
  }
  wipe();   // por si el navegador restauró algo del campo al volver a la página
  btn.addEventListener('click', async () => {
    if(busy || btn.disabled) return;
    let pw = input.value; if(!pw){ render({ state: 'empty' }); armIdle(); return; }
    const my = ++gen; busy = true; stopIdle(); btn.disabled = true; out.textContent = '';
    wipe();   // la huella se calcula a partir de `pw`; el campo ya no necesita conservar la contraseña (ni mostrarla)
    let r;
    try{ r = await pwnCheckPassword(pw); }catch(_){ r = { state: 'unavailable', code: 'error' }; }
    pw = null;
    if(my !== gen) return;   // se canceló, se borró, se salió del módulo o hubo otra consulta: no se pinta nada (el reinicio ya restauró el botón)
    busy = false; btn.disabled = false;
    render(r); armIdle();
  });
  if(clearBtn) clearBtn.addEventListener('click', () => reset('clear'));
  if(show) show.addEventListener('change', () => { input.type = show.checked ? 'text' : 'password'; armIdle(); });
  if(block){ ['input', 'keydown', 'pointerdown', 'focusin'].forEach(t => block.addEventListener(t, armIdle, true)); }
  if(details) details.addEventListener('toggle', () => { if(!details.open) reset('collapsed'); });
  document.addEventListener('visibilitychange', () => { if(document.visibilityState === 'hidden') reset('hidden'); });
  addEventListener('pagehide', () => reset('pagehide'));
  addEventListener('pageshow', e => { if(e.persisted) reset('pageshow'); });
  window.vigiaPwnReset = reason => reset(reason || 'external');          // borrado general de sesión (Centro de privacidad)
  window.vigiaPwnOnTab = name => { if(name !== 'email') reset('left_module'); };   // salir del módulo de correo
})();
