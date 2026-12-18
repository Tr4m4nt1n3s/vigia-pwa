(self.__vigiaParts = self.__vigiaParts || []).push('boot/antiframe@v229');
/* v208 — anti-incrustación (clickjacking). frame-ancestors no funciona desde <meta>; si otra página origen distinto
   incrusta Vigía en un marco, se oculta el documento. Una incrustación del mismo origen sigue permitida. */
(function(){ try{ if(window.top === window.self) return; var same = false; try{ same = window.top.location.origin === window.location.origin; }catch(e){ same = false; } if(!same){ document.documentElement.style.display = 'none'; } }catch(e){ document.documentElement.style.display = 'none'; } })();
