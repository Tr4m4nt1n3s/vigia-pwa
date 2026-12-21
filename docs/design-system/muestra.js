// Muestra local: #oscuro y/o #avanzado en la dirección cambian el tema y el modo (sin guardar nada).
(function(){ var h = location.hash || ''; document.body.classList.toggle('theme-dark', /oscuro/.test(h)); document.body.classList.toggle('mode-avanzado', /avanzado/.test(h)); })();
