(self.__vigiaParts = self.__vigiaParts || []).push('ui/guide@v230');
/* =========================================================================
   GUÍA — Glosario, preguntas frecuentes y explicación de niveles de riesgo.
   Contenido de referencia estático (no depende del historial de análisis),
   pensado para alguien con muy pocos conocimientos de ciberseguridad.
   ========================================================================= */

document.querySelectorAll('#panel-guia .tabbtn-inline button').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('#panel-guia .tabbtn-inline button').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    setAriaTab(btn);
    const mode = btn.dataset.mode;
    document.getElementById('guia-glosario-block').style.display = mode==='glosario' ? '' : 'none';
    document.getElementById('guia-niveles-block').style.display = mode==='niveles' ? '' : 'none';
    document.getElementById('guia-calculo-block').style.display = mode==='calculo' ? '' : 'none';
    document.getElementById('guia-habitos-block').style.display = mode==='habitos' ? '' : 'none';
    document.getElementById('guia-faq-block').style.display = mode==='faq' ? '' : 'none';
  });
});

document.querySelectorAll('.mode-switch-btn[data-mode]').forEach(btn=>{
  btn.addEventListener('click', ()=> setResultMode(btn.dataset.mode));
});

/* ---------- Historial: sub-pestañas Resumen / Análisis anteriores (fusión de las antiguas
   pestañas "Actividad" e "Historial", punto 18 de la auditoría UX, para pasar de 6 a 5
   pestañas principales en móvil) ---------- */
document.querySelectorAll('#panel-historial .tabbtn-inline button').forEach(btn=>{
  btn.addEventListener('click', ()=>{
    document.querySelectorAll('#panel-historial .tabbtn-inline button').forEach(b=>b.classList.remove('active'));
    btn.classList.add('active');
    setAriaTab(btn);
    const mode = btn.dataset.mode;
    document.getElementById('historial-resumen-block').style.display = mode==='resumen' ? '' : 'none';
    document.getElementById('historial-lista-block').style.display = mode==='anteriores' ? '' : 'none';
  });
});

const GLOSARIO = [
  { t:'Phishing', i:'🎣', cat:'Amenazas', d:'Mensajes o webs falsas que imitan a una empresa o persona de confianza para robarte contraseñas, datos bancarios o dinero. Es la técnica de fraude online más común.' },
  { t:'Smishing', i:'💬', cat:'Amenazas', d:'Phishing hecho por SMS. Suele avisar de un paquete retenido, una multa o un problema con tu cuenta, con un enlace a una web falsa.' },
  { t:'Quishing', i:'📷', cat:'Amenazas', d:'Phishing mediante un código QR. El código oculta su destino real hasta que lo escaneas, por eso es tan efectivo pegado en carteles, parquímetros o menús.' },
  { t:'Vishing', i:'📞', cat:'Amenazas', d:'Igual que el phishing pero por llamada de teléfono: el estafador se hace pasar por tu banco, la policía o soporte técnico.' },
  { t:'Typosquatting', i:'🕵️', cat:'Amenazas', d:'Registrar un dominio casi idéntico a uno real cambiando una letra (p. ej. "paypa1.com" en vez de "paypal.com") para engañar a simple vista.' },
  { t:'Homógrafos (ataque de)', i:'👁️', cat:'Amenazas', d:'Usar letras de otro alfabeto que se ven casi iguales a las nuestras (por ejemplo una "a" cirílica) para crear un dominio que parece idéntico al real pero no lo es.' },
  { t:'Malware', i:'🦠', cat:'Amenazas', d:'Cualquier programa diseñado para dañar, espiar o tomar control de un dispositivo sin tu permiso. Es la palabra general; virus, troyano y ransomware son tipos concretos.' },
  { t:'Ransomware', i:'🔒', cat:'Amenazas', d:'Malware que cifra tus archivos y pide un rescate (normalmente en criptomonedas) para devolvértelos.' },
  { t:'Spyware', i:'🕶️', cat:'Amenazas', d:'Software que te espía en silencio: lee tus mensajes, tu ubicación o tu actividad, sin que lo notes.' },
  { t:'Troyano', i:'🐴', cat:'Amenazas', d:'Malware disfrazado de programa útil o inofensivo. Como el caballo de Troya, hace daño una vez que ya lo has "dejado entrar".' },
  { t:'Keylogger', i:'⌨️', cat:'Amenazas', d:'Programa que registra todo lo que escribes, incluidas tus contraseñas, y lo envía al atacante.' },
  { t:'Botnet', i:'🤖', cat:'Amenazas', d:'Red de dispositivos infectados (ordenadores, cámaras, routers…) controlados a distancia por un atacante, normalmente sin que sus dueños lo sepan.' },
  { t:'Wangiri ("llamada perdida")', i:'☎️', cat:'Amenazas', d:'Estafa telefónica: te llaman, cuelgan tras un tono, y si devuelves la llamada te cobran una tarifa internacional muy alta.' },
  { t:'Ingeniería social', i:'🎭', cat:'Amenazas', d:'Manipular a una persona (no a un ordenador) para que baje la guardia: urgencia, miedo, autoridad falsa o curiosidad son sus herramientas favoritas.' },
  { t:'Esteganografía', i:'🖼️', cat:'Amenazas', d:'Ocultar datos o archivos dentro de otro archivo (por ejemplo, dentro de una imagen) para que pasen desapercibidos.' },
  { t:'Polyglot (archivo)', i:'🎨', cat:'Amenazas', d:'Un archivo que es válido a la vez como dos formatos distintos (por ejemplo, imagen y ZIP), usado para colar contenido oculto pasando controles automáticos.' },
  { t:'Zip Slip / salida de directorio', i:'📂', cat:'Amenazas', d:'Fallo en un archivo comprimido donde un nombre de archivo con "../" intenta escribir fuera de la carpeta donde se está descomprimiendo.' },
  { t:'Inyección de plantilla remota', i:'📄', cat:'Amenazas', d:'Un documento de Office que, al abrirse, descarga contenido (incluidas macros) desde internet sin avisarte.' },
  { t:'Macro', i:'⚙️', cat:'Amenazas', d:'Un pequeño programa incrustado dentro de un documento de Word/Excel/PowerPoint. Muy útil para automatizar tareas, pero también la vía de entrada de malware más clásica en documentos ofimáticos.' },
  { t:'Shell reversa', i:'🔌', cat:'Amenazas', d:'Técnica con la que un atacante consigue que un dispositivo infectado se conecte de vuelta a él y le ceda el control remoto.' },
  { t:'XXE (entidad externa XML)', i:'🧩', cat:'Amenazas', d:'Fallo técnico en archivos XML/SVG que, en programas mal protegidos, puede usarse para leer archivos del sistema.' },
  { t:'URL', i:'🔗', cat:'Técnico', d:'La dirección completa de una página web (p. ej. https://ejemplo.com/pagina).' },
  { t:'Dominio', i:'🌐', cat:'Técnico', d:'El nombre principal de una web dentro de una URL. En https://ejemplo.com/pagina, el dominio es "ejemplo.com".' },
  { t:'TLD (extensión de dominio)', i:'🏷️', cat:'Técnico', d:'La parte final de un dominio (.com, .es, .tk…). Algunas extensiones son gratuitas o muy baratas y se usan mucho en campañas de phishing masivo.' },
  { t:'IP pública / privada', i:'🔢', cat:'Técnico', d:'Cada dispositivo conectado a internet tiene una dirección numérica (IP). Las "públicas" identifican tu conexión en internet; las "privadas" solo existen dentro de tu propia red doméstica.' },
  { t:'CGNAT', i:'🏢', cat:'Técnico', d:'Técnica con la que un operador de internet comparte una misma IP pública entre varios clientes a la vez.' },
  { t:'DNS', i:'📖', cat:'Técnico', d:'El "listín telefónico" de internet: traduce nombres de dominio (ejemplo.com) a direcciones IP.' },
  { t:'Registro MX', i:'📮', cat:'Técnico', d:'La entrada DNS que indica qué servidores gestionan el correo de un dominio. Un dominio sin registros MX no puede recibir email de forma legítima.' },
  { t:'HTTPS / Certificado SSL', i:'🔐', cat:'Técnico', d:'El candado que ves en el navegador. Indica que la conexión va cifrada, pero no que el sitio sea de confianza. Un sitio de phishing también puede tener HTTPS.' },
  { t:'Firma digital', i:'✍️', cat:'Técnico', d:'Un sello que certifica quién publicó un programa y que no se ha modificado desde entonces. Un ejecutable sin firmar no es necesariamente malicioso, pero merece más precaución.' },
  { t:'Hash (SHA-256)', i:'#️⃣', cat:'Técnico', d:'Una "huella digital" única de un archivo: si cambia un solo byte, el hash cambia por completo. Sirve para comprobar si dos archivos son exactamente el mismo, aunque tengan nombres distintos.' },
  { t:'Rastreador (tracker)', i:'📡', cat:'Técnico', d:'Código dentro de una app o web que recopila datos de uso (a veces también de tu dispositivo) y los envía a empresas de publicidad o analítica.' },
  { t:'Metadatos EXIF', i:'🗂️', cat:'Técnico', d:'Información oculta dentro de una foto: modelo de cámara, fecha, y a veces la ubicación GPS exacta donde se tomó.' },
  { t:'Entropía (de un archivo)', i:'🎲', cat:'Técnico', d:'Una medida de lo "aleatorio" que parece el contenido de un archivo. Un valor muy alto suele indicar que está comprimido o cifrado, habitual tanto en software legítimo como en malware que intenta ocultarse.' },
  { t:'OTP / Código de verificación', i:'🔑', cat:'General', d:'Un código de un solo uso que te envían por SMS o app para confirmar que eres tú. Nunca debes compartirlo con nadie, ni siquiera con quien dice ser tu banco.' },
  { t:'VPN', i:'🛡️', cat:'General', d:'Una conexión que cifra tu tráfico y oculta tu IP real, normalmente para mayor privacidad al navegar.' },
  { t:'Antivirus / MTD', i:'🧯', cat:'General', d:'Software que analiza y bloquea amenazas en tu dispositivo. "MTD" (Mobile Threat Defense) es la versión pensada para móviles. Vigía es un complemento a estas herramientas, no un sustituto.' },
  { t:'SIEM', i:'📊', cat:'General', d:'Sistema que usan los equipos de seguridad profesionales para reunir y analizar en un solo sitio todas las alertas de una organización. El apartado "Patrones detectados" del Dashboard de Vigía se inspira en esta idea, a pequeña escala.' },

  // --- Términos añadidos tras las ampliaciones de correo, SMS, apps móviles, URLs y fugas de IP/DNS ---
  { t:'SPF (Sender Policy Framework)', i:'📤', cat:'Técnico', d:'Lista publicada por un dominio con los servidores autorizados a enviar correo en su nombre. Si un email dice venir de "tubanco.com" pero no sale de uno de esos servidores, el SPF debería marcarlo como sospechoso.' },
  { t:'DKIM (DomainKeys Identified Mail)', i:'🔏', cat:'Técnico', d:'Una firma criptográfica invisible añadida a un correo por el servidor que lo envía. Permite comprobar que el contenido no se ha modificado por el camino, parecido a un lacre digital en un sobre.' },
  { t:'DMARC', i:'📋', cat:'Técnico', d:'La política que le dice a los servidores receptores qué hacer con un correo que falla las comprobaciones de SPF o DKIM: dejarlo pasar, mandarlo a spam, o rechazarlo directamente.' },
  { t:'Cabecera "Received" (ruta del mensaje)', i:'🛤️', cat:'Técnico', d:'Cada servidor por el que pasa un correo añade una línea invisible con la fecha y el servidor anterior. Juntas forman el recorrido completo del mensaje, del origen al buzón final.' },
  { t:'BIN (Bank Identification Number)', i:'💳', cat:'Técnico', d:'Los primeros dígitos de una tarjeta de pago, que identifican el banco emisor y la red (Visa, Mastercard…). Ningún banco legítimo te pedirá nunca tu número de tarjeta completo por SMS o correo.' },
  { t:'Algoritmo de Luhn', i:'🔢', cat:'Técnico', d:'Una fórmula matemática sencilla que usan todas las tarjetas de pago para detectar errores al teclear el número. Sirve para comprobar si una secuencia de dígitos podría ser una tarjeta real, no si esa tarjeta concreta existe o está activa.' },
  { t:'Spoofing (suplantación técnica)', i:'🎭', cat:'Amenazas', d:'Falsificar el origen aparente de algo: el remitente de un correo o SMS, la IP de una conexión, o el nombre que aparece en una llamada. La ingeniería social es el "cómo" psicológico de un engaño; el spoofing es su "cómo" técnico.' },
  { t:'Packer / protector de apps', i:'📦', cat:'Amenazas', d:'Herramienta que comprime y ofusca el código de una app para dificultar su ingeniería inversa. Se usa tanto para proteger apps legítimas como, a veces, para ocultar malware dentro de una app repaquetada.' },
  { t:'Certificado de depuración (debug)', i:'🐞', cat:'Técnico', d:'La firma "de pruebas" que usan los programadores de Android mientras desarrollan una app, antes de publicarla oficialmente. Si una app instalada usa esta firma, nunca debería haber llegado así al usuario final.' },
  { t:'Perfil de aprovisionamiento (iOS)', i:'📲', cat:'Técnico', d:'Un permiso especial de Apple que autoriza instalar una app de iOS fuera de la App Store (en pruebas, o en distribución interna de una empresa). Su presencia indica que la app no pasó por la revisión habitual de Apple.' },
  { t:'WHOIS / RDAP', i:'📇', cat:'Técnico', d:'El registro público de quién y cuándo se registró un dominio. RDAP es la versión moderna de WHOIS, accesible por internet como los demás servicios web. Un dominio registrado hace pocos días es una señal de alerta habitual en campañas de phishing de corta duración.' },
  { t:'ASN (Sistema Autónomo)', i:'🏭', cat:'Técnico', d:'El número que identifica a la organización (operador, empresa de hosting…) dueña de un bloque de direcciones IP en internet. Ayuda a saber quién aloja realmente un sitio, más allá del nombre de dominio.' },
  { t:'Punycode', i:'🔤', cat:'Técnico', d:'La forma de escribir un dominio con letras no latinas (como "ñ", o alfabeto cirílico o chino) usando solo caracteres ASCII, con el prefijo "xn--". Es una técnica legítima de internacionalización, pero también la base técnica del ataque de homógrafos.' },
  { t:'DGA (dominio generado algorítmicamente)', i:'🎰', cat:'Amenazas', d:'Técnica de malware que genera automáticamente miles de nombres de dominio con aspecto aleatorio, para que sea casi imposible bloquearlos todos por adelantado.' },
  { t:'Transparencia de certificados (CT Logs)', i:'📜', cat:'Técnico', d:'Un registro público e inmutable de todos los certificados HTTPS emitidos en internet. Permite comprobar exactamente cuándo se emitió el certificado de un dominio, muy útil para detectar sitios de phishing recién montados.' },
  { t:'Huella digital (fingerprint) de un sitio o archivo', i:'🧬', cat:'Técnico', d:'Un identificador compacto calculado a partir de varias características de algo (una web, una app, un archivo) que permite reconocer si ese mismo patrón vuelve a aparecer en otro sitio distinto, muy usado para rastrear kits de phishing reutilizados.' },
  { t:'Fuga de DNS (DNS leak)', i:'🕳️', cat:'General', d:'Cuando, a pesar de usar una VPN, las peticiones para "traducir" nombres de dominio a IP siguen saliendo por tu operador de internet real en vez de por el túnel cifrado, revelando qué webs visitas aunque el resto del tráfico esté protegido.' },
  { t:'WebRTC', i:'📹', cat:'Técnico', d:'Tecnología integrada en los navegadores para videollamadas y conexiones directas entre dispositivos sin pasar por un servidor intermedio. Como necesita conocer tu IP real para funcionar, es una vía conocida de fuga de IP incluso con VPN activa.' },

  // --- Términos generales de cultura de seguridad, no ligados a ninguna función concreta de Vigía,
  //     añadidos porque tienen alto valor práctico para el usuario objetivo (protección cotidiana) ---
  { t:'Verificación en dos pasos (2FA / MFA)', i:'🔐', cat:'General', d:'Exigir un segundo dato además de la contraseña para iniciar sesión (un código, tu huella, una app autenticadora). Es la medida individual más eficaz contra el robo de cuentas, incluso si tu contraseña llega a filtrarse.' },
  { t:'Filtración de datos (data breach)', i:'💥', cat:'Amenazas', d:'Cuando una empresa sufre un robo o fuga de su base de datos de usuarios (contraseñas, correos, tarjetas…). Si tu contraseña apareció en una filtración antigua, cualquiera puede probarla en otras webs donde la hayas reutilizado.' },
  { t:'Zero-day (vulnerabilidad de día cero)', i:'💣', cat:'Amenazas', d:'Un fallo de seguridad que los atacantes ya conocen y explotan antes de que el fabricante del software haya tenido tiempo de arreglarlo, de ahí el nombre, "día cero" de protección disponible.' },
  { t:'Gestor de contraseñas', i:'🗝️', cat:'General', d:'Una app que genera y guarda contraseñas únicas y complejas para cada sitio, para que no tengas que memorizarlas ni reutilizar la misma en todas partes. Reutilizar contraseñas es una de las causas más comunes de que una sola filtración afecte a varias cuentas tuyas.' },
  { t:'Cifrado de extremo a extremo (E2EE)', i:'🔗', cat:'General', d:'Un mensaje se cifra en tu propio dispositivo y solo se descifra en el del destinatario. Ni siquiera la empresa que gestiona la app (WhatsApp, Signal…) puede leerlo por el camino.' },
];

// Petición del usuario: los términos del glosario se mostraban en una única lista alfabética
// larga (con la categoría solo como texto suelto junto a cada uno) — costaba encontrar un
// término sin conocer ya su nombre exacto. Agrupados por categoría, mismo patrón ya usado en
// renderFaq() más abajo (encabezado con icono + FAQ_CATEGORIES). Dentro de cada categoría se
// mantiene el orden alfabético de siempre.
const GLOSARIO_CATEGORIES = ['General', 'Amenazas', 'Técnico'];
const GLOSARIO_CATEGORY_ICON = { 'General':'icon-help', 'Amenazas':'icon-alert-circle', 'Técnico':'icon-code' };
function renderGlosario(filter){
  const list = document.getElementById('glosario-list');
  const empty = document.getElementById('glosario-empty');
  const q = (filter||'').trim().toLowerCase();
  const items = GLOSARIO.filter(g => !q || g.t.toLowerCase().includes(q) || g.d.toLowerCase().includes(q));
  empty.style.display = items.length ? 'none' : '';
  let html = '';
  GLOSARIO_CATEGORIES.forEach(cat=>{
    const catItems = items.filter(g=>g.cat===cat).sort((a,b)=>a.t.localeCompare(b.t,'es'));
    if(!catItems.length) return;
    html += `<h3 class="settings-group-title"><svg aria-hidden="true" style="width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:1.4;vertical-align:-2px;margin-right:5px;"><use href="#${GLOSARIO_CATEGORY_ICON[cat]}"></use></svg>${escapeHtml(cat)}</h3>`;
    html += catItems.map(g => `<details class="finding-bullet">
      <summary><span class="f-icon">${g.i}</span><span class="f-title-text">${escapeHtml(g.t)}</span></summary>
      <div class="f-desc">${escapeHtml(g.d)}</div>
    </details>`).join('');
  });
  list.innerHTML = html;
}
document.getElementById('glosario-search').addEventListener('input', (e)=>renderGlosario(e.target.value));

const FAQ_CATEGORIES = ['Vigía y funcionamiento','Privacidad y seguridad','Análisis','Interpretación','Uso cotidiano'];
const FAQ_CATEGORY_ICON = { 'Vigía y funcionamiento':'icon-shield', 'Privacidad y seguridad':'icon-lock', 'Análisis':'icon-search', 'Interpretación':'icon-target', 'Uso cotidiano':'icon-chat' };
const FAQ = [
  { cat:'Vigía y funcionamiento', q:'¿Quién ha hecho Vigía? ¿Está creado por Inteligencia Artificial?', link:{text:'Jorge Bayán Escobar', href:'https://jorgebayanescobar.es'}, a:'Vigía es un proyecto personal de Jorge Bayán Escobar, creado conjuntamente con ayuda de IA. No es una herramienta generada de forma automática ni sin supervisión. La IA ha asistido a escribir e iterar el código, pero cada decisión de fondo la toma el autor: qué se construye y qué se descarta, cómo se valida cada función antes de incluirse, y la propia filosofía de la app (local-first, sin dependencias frágiles, sin simular resultados que no se puedan garantizar de verdad). Buena parte de las funciones se han validado con pruebas reales antes de entregarse, por ejemplo, certificados X.509 generados a mano para probar el analizador de apps, o los hashes de integridad (SRI) de las librerías externas, que el propio autor generó y verificó con sus propias herramientas. Es, en resumen, un desarrollo asistido por IA pero dirigido, revisado y decidido por una persona, no una app "hecha sola".' },
  { cat:'Vigía y funcionamiento', q:'¿Puedo comprobar si una contraseña mía ha sido filtrada? ¿Por qué Vigía no sube archivos a Jotti o MetaDefender?', a:'Sí, en Correo → «Proteger mis propias cuentas»: Vigía calcula la huella de tu contraseña en tu dispositivo y, con tu permiso, envía solo 5 caracteres de esa huella a Have I Been Pwned (nunca la contraseña). No se guarda en el historial ni en los informes. Servicios como Jotti o MetaDefender exigen subir el archivo (o una clave) y pueden compartirlo con terceros, así que Vigía no los integra ni sube nada automáticamente: para archivos usa el hash.' },
  { cat:'Vigía y funcionamiento', q:'¿Qué es Vigía exactamente?', a:'Una app que analiza URLs, correos, SMS, apps, imágenes, documentos y más, en busca de señales conocidas de phishing, malware y fraude. Pegas o subes lo que te genera dudas, y Vigía lo analiza al momento en tu propio navegador, sin que nada salga de tu dispositivo salvo que tú lo pidas expresamente (por ejemplo, para ver a dónde lleva realmente un enlace acortado) — y siempre de forma puntual, nunca automática. Funciona como apoyo antes de abrir algo que te genera dudas, no como un antivirus completo.' },
  { cat:'Vigía y funcionamiento', q:'¿Vigía es una aplicación de verdad o solo una página web?', a:'Vigía es una PWA (Progressive Web App): funciona como una página web normal, sin instalar nada, pero también puedes añadirla a tu pantalla de inicio para tener un acceso directo y una experiencia parecida a la de una app tradicional (pantalla completa, icono propio). No hace falta pasar por ninguna tienda de aplicaciones.' },
  { cat:'Vigía y funcionamiento', q:'¿Vigía sustituye a un antivirus o a mi banco avisándome de fraudes?', a:'No. Vigía es un complemento heurístico: te ayuda a detectar señales de riesgo con la información que le das, pero no analiza el comportamiento en tiempo real de tu dispositivo ni tiene una base de datos oficial de amenazas conocidas como sí tienen los antivirus.' },
  { cat:'Vigía y funcionamiento', q:'¿Vigía funciona sin conexión a internet? ¿Y para instalarla o llegar a ella?', a:'Para abrir Vigía por primera vez, o para instalarla como app, siempre hace falta conexión, igual que para entrar en cualquier página web. Una vez que la has cargado al menos una vez, la app "recuerda" su propia interfaz y el motor de análisis básico (URLs, SMS, cálculo de hashes, heurísticas de texto…), así que muchos análisis pueden seguir funcionando después sin conexión. Pero ojo: eso NO incluye las consultas a servicios de terceros (comprobar un WHOIS, resolver un DNS, geolocalizar una IP, consultar VirusTotal) ni las herramientas que se cargan bajo demanda la primera vez que las usas (exportar a PDF, leer un QR desde imagen, descomprimir un ZIP, hacer OCR en una captura). Todo eso sigue necesitando conexión cada vez, esté o no instalada la app.' },
  { cat:'Vigía y funcionamiento', q:'¿Cuánto espacio ocupa Vigía en mi dispositivo?', a:'Muy poco, en cualquier caso mucho menos que una app tradicional. Al instalarla, tu navegador guarda en caché el "esqueleto" de la app (lo necesario para que funcione sin conexión) y, aparte, el historial de tus análisis en texto plano, que ocupa muy poco incluso con muchas entradas. No hay una cifra fija en MB porque depende del navegador y del dispositivo, pero puedes consultar el uso real en cualquier momento desde los ajustes de almacenamiento de tu propio navegador o sistema, donde aparecerá Vigía como cualquier otro sitio instalado.' },
  { cat:'Vigía y funcionamiento', q:'¿Puedo instalar Vigía como si fuera una app?', a:'Sí, desde el menú de tu navegador ("Añadir a pantalla de inicio" o "Instalar app"). Todo el análisis ocurre en este único archivo HTML, sin servidor ni build — pero la instalación como PWA necesita además dos archivos auxiliares muy pequeños (el manifiesto y el Service Worker) junto a él. Por eso algunas funciones (como recibir contenido compartido desde otra app) solo funcionan completamente si alojas los tres archivos juntos en un servidor propio con HTTPS. El contenido compartido lo recibe el Service Worker de tu propio dispositivo y no se envía al servidor que aloja Vigía, siempre que ese Service Worker esté activo.' },
  { cat:'Vigía y funcionamiento', q:'¿Puedo desinstalar Vigía si ya no la quiero?', a:'Sí, exactamente igual que cualquier otra app instalada en tu dispositivo, desde el propio icono o los ajustes de aplicaciones. Desinstalarla quita el acceso directo y la ventana propia de la app, pero no garantiza que se borren tus datos: el historial de análisis, tus preferencias y la copia local de la interfaz pertenecen al sitio de Vigía dentro del navegador, y que se eliminen o no al desinstalar depende del navegador y del sistema (algunos preguntan si quieres borrar también los datos del sitio y otros no; en iOS, la app añadida a la pantalla de inicio puede tener su propio almacenamiento, separado del de Safari). Para borrar el historial usa «Borrar historial» en la pestaña Análisis (no elimina preferencias ni la copia local); para quitarlo todo, borra los datos del sitio desde los ajustes de tu navegador. Mientras no lo hagas, puedes seguir usando Vigía desde el navegador.' },
  { cat:'Vigía y funcionamiento', q:'¿Vigía puede eliminar un virus o limpiar mi dispositivo?', a:'No. Vigía solo analiza e informa; no puede desinfectar, poner en cuarentena ni eliminar nada de tu dispositivo. Para eso necesitas un antivirus real.' },
  { cat:'Privacidad y seguridad', q:'¿Mis datos se guardan en algún servidor?', a:'No. Todo el análisis ocurre en tu propio navegador: cuando pegas o subes algo, Vigía nunca lo envía a ningún servidor propio, ni siquiera para analizarlo. El historial de tus análisis se guarda únicamente en este navegador (localStorage), en tu propio dispositivo. Puedes borrarlo cuando quieras desde la pestaña Análisis, o activar en Ajustes → Privacidad «No guardar historial» para que los análisis dejen de guardarse desde ese momento (y configurar cuánto tiempo se conservan). Allí mismo está el Centro de privacidad: ves a qué servicios puede llamar Vigía, qué datos recibe cada uno y puedes bloquearlos, o activar el «Modo exclusivamente local» para que no haga ninguna consulta externa. La única excepción son las comprobaciones opcionales que pulsas tú mismo (como resolver un enlace acortado o consultar un dominio), que sí consultan a un servicio externo — Vigía siempre te lo indica antes.' },
  { cat:'Privacidad y seguridad', q:'¿Vigía necesita acceder a mis fotos, contactos o archivos?', a:'No pide acceso automático a nada de eso. Todos los archivos que analizas los eliges tú mismo cada vez, mediante el propio selector de archivos de tu sistema operativo — Vigía no tiene ni pide permiso para leer tu galería completa, tus contactos ni tu almacenamiento en general, solo ve el archivo puntual que tú decides subirle. El único permiso real de dispositivo que puede llegar a pedirte el navegador es el de la cámara, y solo si eliges usar el escaneo de código QR en vivo; siempre verás antes el aviso de permiso estándar de tu propio navegador, y puedes negarlo y subir la imagen del QR en su lugar sin perder esa función.' },
  { cat:'Privacidad y seguridad', q:'¿Vigía puede infectar mi dispositivo con lo que analizo?', a:'No debería, y así está diseñada a propósito: Vigía nunca ejecuta ni abre los archivos que le subes, solo lee su estructura para analizarla (por ejemplo, extrae metadatos o cabeceras, nunca los ejecuta ni los interpreta como un programa). Al ser una página web, se ejecuta además dentro del entorno aislado de tu navegador, con las mismas protecciones que cualquier otra web. Aun así, es buena práctica mantener siempre actualizado tu navegador y tu sistema operativo, como con cualquier otro programa.' },
  { cat:'Interpretación', q:'Un análisis me ha dado "sin señales relevantes", ¿significa que es 100% seguro?', a:'No. Significa que no se ha detectado ninguno de los patrones que Vigía sabe reconocer, pero ningún analizador automático puede garantizar seguridad absoluta. Sigue aplicando el sentido común.' },
  { cat:'Interpretación', q:'¿Qué significan exactamente los niveles de riesgo (bajo, medio, alto, crítico)?', a:'Cada nivel corresponde a un rango de puntos según cuántas señales de riesgo se han encontrado y de qué gravedad son: de "sin señales relevantes" a "riesgo crítico", donde ya se trata como una amenaza confirmada. Tienes el desglose completo, con los rangos exactos de cada nivel, en Aprender → Cómo se calcula el nivel de riesgo.' },
  { cat:'Interpretación', q:'¿Qué tipo de amenazas NO puede detectar Vigía?', a:'Al analizar solo la estructura de lo que le das (sin ejecutar nada ni observar comportamiento en tiempo real), a Vigía se le escapan por diseño cosas como: malware polimórfico que cambia de forma para evadir cada análisis; payloads que se descargan después de superar la primera comprobación; vulnerabilidades de día cero (zero-day) aún desconocidas; campañas de phishing dirigido (spear-phishing) muy elaboradas y personalizadas sin los patrones típicos; o una amenaza ya activa en internet hoy mismo pero con una estructura "limpia" (sin typosquatting, sin TLD sospechoso). Es una capa de detección temprana de patrones conocidos, no un motor antivirus con inteligencia de amenazas en tiempo real. Combínalo siempre con tu propio criterio y con un antivirus/MTD real en tu dispositivo.' },
  { cat:'Interpretación', q:'¿Por qué el mismo enlace o archivo puede dar puntuaciones distintas si lo repito?', a:'No debería, salvo que uses una comprobación que consulta un servicio externo (por ejemplo, ver a dónde redirige un enlace) y ese servicio dé una respuesta distinta en ese momento. El análisis heurístico local siempre es el mismo para el mismo contenido.' },
  { cat:'Análisis', q:'¿Qué puedo analizar exactamente con Vigía?', a:'URLs y dominios (incluida la fuga de IP/DNS de tu propia conexión), correos electrónicos (.eml/.msg o una simple captura), SMS y mensajes de texto, aplicaciones móviles (.apk/.ipa o buscándolas en la tienda), archivos ejecutables y scripts, archivos comprimidos, documentos ofimáticos y PDF, imágenes (metadatos EXIF y esteganografía), y códigos QR, tanto subiendo la imagen como escaneándolos en directo con la cámara.' },
  { cat:'Uso cotidiano', q:'He recibido un enlace por WhatsApp, SMS o correo. ¿Puedo analizarlo antes de abrirlo?', a:'Sí, y es justo para eso para lo que está pensada Vigía. Si la tienes instalada, puedes usar directamente el menú "Compartir" de tu móvil desde WhatsApp, Mensajes o el correo y elegir Vigía: se abrirá con el texto ya cargado en el análisis correspondiente. Si no, simplemente copia el enlace o el mensaje y pégalo tú mismo en el módulo de URL o de SMS antes de abrirlo por su cuenta.' },
  { cat:'Uso cotidiano', q:'¿Qué hago si un análisis me da un riesgo alto o crítico?', a:'No abras el enlace, no descargues el archivo, ni introduzcas datos personales. Si ya lo hiciste antes de analizarlo, cambia tus contraseñas y contacta con tu banco o la entidad implicada si compartiste datos sensibles.' },
  { cat:'Uso cotidiano', q:'¿Por qué a veces me pide un código de verificación (OTP) que nunca debo compartir?', a:'Porque compartir ese código es, en la práctica, dar acceso a tu cuenta a quien te lo pida. Ninguna entidad legítima te lo pedirá nunca por teléfono, SMS o chat.' },
  { cat:'Uso cotidiano', q:'¿Qué hago si recibo algo sospechoso que Vigía no sabe analizar?', a:'Desconfía igualmente si algo te genera dudas: pide prisa, dinero, datos personales, o viene de alguien que no esperabas. Ante la duda, contacta directamente con la entidad implicada por un canal oficial que tú mismo busques, nunca por el que te ha contactado a ti.' },
];
function renderFaq(){
  let html = '';
  FAQ_CATEGORIES.forEach(cat=>{
    const items = FAQ.filter(f=>f.cat===cat);
    if(!items.length) return;
    html += `<h3 class="settings-group-title"><svg aria-hidden="true" style="width:15px;height:15px;stroke:currentColor;fill:none;stroke-width:1.4;vertical-align:-2px;margin-right:5px;"><use href="#${FAQ_CATEGORY_ICON[cat]}"></use></svg>${escapeHtml(cat)}</h3>`;
    html += items.map(f => {
      // Petición del usuario: en "¿Quién ha hecho Vigía?" el nombre del autor pasa a ser un
      // enlace a su portfolio. f.a se escapa igual que siempre (nunca se inserta HTML crudo
      // desde el propio texto); el enlace se añade DESPUÉS de escapar, sustituyendo el
      // fragmento de texto exacto por el mismo texto ya envuelto en <a> — como el texto ya
      // escapado no cambia (son solo letras y acentos, sin caracteres que escapeHtml toque),
      // la sustitución es segura y no abre la puerta a HTML arbitrario en el resto de f.a.
      let answerHtml = escapeHtml(f.a);
      if(f.link){
        answerHtml = answerHtml.replace(escapeHtml(f.link.text), `<a href="${f.link.href}" target="_blank" rel="noopener noreferrer" data-vg-nav="info" class="inline-link">${escapeHtml(f.link.text)}</a>`);
      }
      return `<details class="finding-bullet">
      <summary><span class="f-icon"><svg aria-hidden="true" style="width:14px;height:14px;stroke:currentColor;fill:none;stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round;"><use href="#icon-help"></use></svg></span><span class="f-title-text">${escapeHtml(f.q)}</span></summary>
      <div class="f-desc">${answerHtml}</div>
    </details>`;
    }).join('');
  });
  document.getElementById('faq-list').innerHTML = html;
}

const NIVELES = [
  { score:0,  label:'Sin señales relevantes', range:'0 puntos', color:'var(--safe)', fill:'var(--safe-fill)', icon:'check', desc:'Ningún hallazgo relevante detectado.' },
  { score:5,  label:'Riesgo bajo', range:'1 – 14 puntos', color:'var(--signal)', fill:'var(--signal-fill)', icon:'minus', desc:'Alguna señal menor, poco concluyente por sí sola.' },
  { score:20, label:'Riesgo medio', range:'15 – 34 puntos', color:'var(--warn)', fill:'var(--warn-fill)', icon:'excl', desc:'Una o varias señales que justifican revisar con más atención antes de continuar.' },
  { score:45, label:'Riesgo alto', range:'35 – 59 puntos', color:'var(--risk-high)', fill:'var(--risk-high-fill)', icon:'excl', desc:'Señales claras de un patrón malicioso conocido. No se recomienda continuar sin verificar por otra vía.' },
  { score:75, label:'Riesgo crítico', range:'60 – 100 puntos', color:'var(--danger)', fill:'var(--danger-fill)', icon:'x', desc:'Múltiples señales graves, o una combinación especialmente peligrosa. Trátalo como una amenaza confirmada hasta que se demuestre lo contrario.' },
];
const NIVEL_ICON_SVG = {
  check:'<path d="M5 12.5l4.5 4.5L19 7" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" fill="none"/>',
  minus:'<line x1="6" y1="12" x2="18" y2="12" stroke="#fff" stroke-width="2.6" stroke-linecap="round"/>',
  excl:'<line x1="12" y1="6" x2="12" y2="14" stroke="#fff" stroke-width="2.6" stroke-linecap="round"/><circle cx="12" cy="18" r="1.6" fill="#fff"/>',
  x:'<path d="M7 7l10 10M17 7L7 17" stroke="#fff" stroke-width="2.4" stroke-linecap="round"/>',
};
function renderNiveles(){
  document.getElementById('niveles-list').innerHTML = NIVELES.map(n => `
    <div class="row" style="align-items:center;gap:14px;padding:14px 0;border-bottom:1px solid var(--line);">
      <div style="width:44px;height:44px;border-radius:50%;background:${n.fill};flex:none;display:flex;align-items:center;justify-content:center;">
        <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true">${NIVEL_ICON_SVG[n.icon]}</svg>
      </div>
      <div style="flex:1;min-width:140px;">
        <b style="color:var(--text);font-size:calc(15px * var(--fs-scale));">${escapeHtml(n.label)}</b>
        <div class="hint" style="font-size:calc(12.5px * var(--fs-scale));margin-top:2px;">${escapeHtml(n.desc)}</div>
      </div>
      <div style="font-family:var(--sans);font-size:calc(12.5px * var(--fs-scale));font-weight:600;color:${n.color};white-space:nowrap;
        background:color-mix(in srgb, ${n.color} 14%, transparent);padding:6px 12px;border-radius:20px;">${escapeHtml(n.range)}</div>
    </div>`).join('');
}

document.addEventListener('DOMContentLoaded', ()=>{
  renderGlosario('');
  renderFaq();
  renderNiveles();
});
