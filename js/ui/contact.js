(self.__vigiaParts = self.__vigiaParts || []).push('ui/contact@v231');
/* =========================================================================
   CONTACTO — formulario opt-in vía Formspree (sin backend propio, mismo
   patrón que el resto de la app: nada sale del navegador salvo que el
   usuario pulse expresamente "Enviar"), + enlace directo a GitHub Issues
   para quien prefiera dejar constancia pública o colaborar con el código.
   ========================================================================= */

// Salta a la pestaña de Contacto desde cualquier punto de la app (usado por el enlace del
// footer). Desde que Contacto es su propia pestaña de nav (ya no vive dentro de Ajustes),
// basta con activarla — no hace falta desplazar a ningún bloque interno.
function goToContactSection(){
  activateTab('contacto');
}

const CONTACT_FORM_ENDPOINT = 'https://formspree.io/f/mbgroonp';

const contactForm = document.getElementById('contact-form');
if(contactForm){
  let contactStatusToken = 0;
  contactForm.addEventListener('submit', async (e)=>{
    e.preventDefault();
    const btn = document.getElementById('contact-submit-btn');
    const status = document.getElementById('contact-status');
    const originalLabel = btn.textContent;
    const myToken = ++contactStatusToken; // evita que un aviso viejo borre uno nuevo si se envía otro mensaje antes de que expire
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> enviando…';
    status.innerHTML = '';
    let ok = false;
    const op = privOpBegin('Formulario de contacto'); let timer;
    try{
      // v209: el formulario también pasa por el Centro de privacidad; se avisa si el mensaje parece llevar datos sensibles
      const fd0 = new FormData(contactForm);
      const txt = [...fd0.entries()].filter(e => typeof e[1] === 'string').map(e => e[1]).join('\n');
      const sens = privDetectSensitiveText(txt);
      await requestExternalConsent('formspree', {
        op,
        preview: 'Campos: ' + [...fd0.keys()].join(', ') + ' (' + txt.length + ' caracteres en total)',
        warnings: sens.length ? ['Tu mensaje parece contener ' + sens.join(', ') + '. Si es así, cancela y quítalo antes de enviar.'] : []
      });
      if(!privOpAlive(op)) throw new Error('cancelado');
      timer = setTimeout(() => op.ctl.abort(), 15000);
      const res = await fetch(CONTACT_FORM_ENDPOINT, {
        redirect: 'error', credentials: 'omit', signal: op.ctl.signal,
        method: 'POST',
        headers: { 'Accept': 'application/json' },
        body: fd0,   // v228 (A10): exactamente lo que se consintió
      });
      if(res.ok){
        ok = true;
        status.innerHTML = '<p class="hint" style="color:var(--safe);display:flex;align-items:center;gap:6px;"><svg aria-hidden="true" style="width:15px;height:15px;flex:none;stroke:currentColor;fill:none;stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round;"><use href="#icon-check-circle"></use></svg>Mensaje enviado. Gracias. El autor lo leerá directamente.</p>';
        contactForm.reset();
      }else{
        status.innerHTML = '<p class="hint" style="color:var(--danger);display:flex;align-items:center;gap:6px;"><svg aria-hidden="true" style="width:15px;height:15px;flex:none;stroke:currentColor;fill:none;stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round;"><use href="#icon-x-circle"></use></svg>No se ha podido enviar. Puedes intentarlo de nuevo en unos segundos, o escribir directamente a través de GitHub (más abajo).</p>';
      }
    }catch(err){
      status.innerHTML = '<p class="hint" style="color:var(--danger);display:flex;align-items:center;gap:6px;"><svg aria-hidden="true" style="width:15px;height:15px;flex:none;stroke:currentColor;fill:none;stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round;"><use href="#icon-x-circle"></use></svg>No se ha podido conectar con el servicio de envío. Comprueba tu conexión, o usa el enlace de GitHub de más abajo.</p>';
    }finally{
      clearTimeout(timer); privOpEnd(op);
      btn.disabled = false;
      btn.textContent = originalLabel;
      // El aviso de éxito desaparece solo a los pocos segundos (tiempo de sobra para
      // leerlo) para que, si el usuario envía un segundo mensaje, quede claro si ESE
      // envío tuvo éxito o no, en vez de quedarse leyendo el aviso del anterior.
      // Los avisos de error se dejan fijos, para no perder de vista un fallo real.
      if(ok){
        setTimeout(()=>{
          if(contactStatusToken === myToken) status.innerHTML = '';
        }, 6000);
      }
    }
  });
}
