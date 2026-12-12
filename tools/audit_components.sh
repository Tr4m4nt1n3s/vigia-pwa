#!/usr/bin/env bash
# v215 — Comprobación automatizada de vulnerabilidades conocidas de los componentes del inventario (docs/componentes.json).
# Usa `npm audit` (base de avisos de GitHub/npm). Requiere Node y red hacia registry.npmjs.org. NO ejecuta ni instala código de los
# paquetes (--ignore-scripts, solo genera un lockfile temporal). Sale con código 1 si hay avisos.
# Limitación: solo cubre lo publicado en npm; los recursos que Tesseract.js descarga en tiempo de ejecución desde jsDelivr no se auditan aquí.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
node -e '
const inv = require("./docs/componentes.json"); const dep = {};
inv.components.forEach(c => { dep[c.npm] = c.version; });
require("fs").writeFileSync(process.argv[1] + "/package.json", JSON.stringify({ name:"vigia-audit", version:"0.0.0", private:true, dependencies:dep }, null, 1));
console.log("Componentes:", Object.entries(dep).map(([k,v]) => k + "@" + v).join(", "));
' "$tmp"
cd "$tmp"
npm install --package-lock-only --ignore-scripts --silent
npm audit --audit-level=low && echo "Sin avisos conocidos en npm para estas versiones"
