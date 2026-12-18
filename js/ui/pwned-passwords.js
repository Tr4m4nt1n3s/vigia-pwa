(self.__vigiaParts = self.__vigiaParts || []).push('ui/pwned-passwords@v230');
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
   ========================================================================================================================= */
const PWN_API_BASE = 'https://api.pwnedpasswords.com/range/';
const PWN_MAX_PASSWORD_CHARS = 1024;
const PWN_LIMITS = Object.freeze({ timeoutMs: 15000, maxBytes: 512 * 1024 });
const PWN_LINE_RE = /^([0-9A-F]{35}):([0-9]{1,12})$/;

/* SHA-1 en mayúsculas hexadecimales de la contraseña tal como se escribió (UTF-8, sin recortar ni normalizar). */
async function pwnSha1Hex(text){
  if(!(typeof crypto !== 'undefined' && crypto.subtle && typeof crypto.subtle.digest === 'function')) throw extError('no_crypto', 'Este navegador no ofrece cálculo de huellas (requiere https:// o localhost)');
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/* Pura: interpreta la respuesta del rango y la compara con el sufijo (35 caracteres) en local.
   · Cualquier línea mal formada invalida TODA la respuesta (no se confía a medias en ella).
   · Una respuesta sin ninguna línea válida es «invalid»: un rango real nunca está vacío.
   · Contador 0 = relleno aleatorio de «Add-Padding»: no cuenta como coincidencia. */
function pwnParseRange(text, suffix){
  if(typeof text !== 'string' || typeof suffix !== 'string' || !/^[0-9A-F]{35}$/.test(suffix)) return { state: 'invalid', reason: 'bad_input' };
  let valid = 0, count = 0;
  const lines = text.split('\n');
  for(let i = 0; i < lines.length; i++){
    const line = lines[i].trim().toUpperCase(); if(!line) continue;
    const m = PWN_LINE_RE.exec(line);
    if(!m) return { state: 'invalid', reason: 'malformed_line' };
    valid++;
    if(m[1] === suffix){ const n = Number(m[2]); if(n > count) count = n; }
  }
  if(!valid) return { state: 'invalid', reason: 'empty' };
  return count > 0 ? { state: 'found', count } : { state: 'not_found' };
}

/* Orquestación. Devuelve { state: found|not_found|unavailable|not_sent|cancelled|empty|too_long, count?, code?, message? }.
   Nunca devuelve ni registra la contraseña, la huella ni el prefijo. */
let _pwnActiveOp = null;
async function pwnCheckPassword(password){
  if(typeof password !== 'string' || !password) return { state: 'empty' };
  if(password.length > PWN_MAX_PASSWORD_CHARS) return { state: 'too_long' };
  const op = privOpBegin('Comprobar una contraseña (Pwned Passwords)');
  _pwnActiveOp = op;
  let full = null;
  try{
    full = await pwnSha1Hex(password);
    const suffix = full.slice(5);
    const text = await fetchExternalText(PWN_API_BASE + full.slice(0, 5), {
      op, headers: { 'Add-Padding': 'true' }, maxBytes: PWN_LIMITS.maxBytes, timeoutMs: PWN_LIMITS.timeoutMs,
      statusHints: { 429: ' (demasiadas consultas: espera un momento)' },
      consent: { preview: '5 caracteres de una huella SHA-1 calculada en tu dispositivo (no se muestran ni se guardan)',
        warnings: ['La contraseña y el resto de la huella NO se envían: la comparación se hace en tu dispositivo.', 'No la escribas si crees que este dispositivo está comprometido.'] }
    });
    const r = pwnParseRange(text, suffix);
    if(r.state === 'invalid') return { state: 'unavailable', code: 'bad_shape' };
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
      else if(r && r.code === 'no_crypto') why = 'Este navegador no puede calcular la huella aquí (necesita https:// o localhost).';
      return { tone: 'info', title: 'Comprobación no disponible', body: why + ' Eso NO significa que la contraseña no esté filtrada.' };
    }
  }
}

(function pwnInit(){
  const input = document.getElementById('pwn-input'), btn = document.getElementById('pwn-check-btn');
  if(!input || !btn) return;
  const clearBtn = document.getElementById('pwn-clear-btn'), show = document.getElementById('pwn-show'), out = document.getElementById('pwn-result');
  const render = r => {
    out.textContent = '';
    const t = pwnResultText(r); if(!t.title) return;
    const box = document.createElement('div'); box.className = 'result-block pwn-' + t.tone;
    const h = document.createElement('h3'); h.textContent = t.title; box.appendChild(h);
    if(t.body){ const p = document.createElement('p'); p.className = 'hint'; p.textContent = t.body; box.appendChild(p); }
    out.appendChild(box);
  };
  let seq = 0;
  const wipe = () => { input.value = ''; input.type = 'password'; if(show) show.checked = false; };
  btn.addEventListener('click', async () => {
    if(btn.disabled) return;
    const pw = input.value; if(!pw){ render({ state: 'empty' }); return; }
    const my = ++seq; btn.disabled = true; out.textContent = '';
    const r = await pwnCheckPassword(pw);
    if(my !== seq) return;   // la persona pulsó «Borrar» mientras tanto: no se pinta nada
    btn.disabled = false;
    render(r);
    if(r.state === 'found' || r.state === 'not_found') wipe();   // con un resultado real el campo se vacía; ante un fallo se conserva para reintentar
  });
  if(clearBtn) clearBtn.addEventListener('click', () => { seq++; if(_pwnActiveOp){ try{ _pwnActiveOp.ctl.abort(); }catch(_){ /* nada */ } } wipe(); out.textContent = ''; btn.disabled = false; });
  if(show) show.addEventListener('change', () => { input.type = show.checked ? 'text' : 'password'; });
  addEventListener('pagehide', wipe);
})();
