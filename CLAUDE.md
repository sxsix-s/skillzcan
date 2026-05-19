# SkillScan

> Contexto persistente del proyecto. Mantener este archivo actualizado cuando cambie la visión, el alcance o la arquitectura.

## Visión

**SkillScan** es una herramienta de línea de comandos para auditar la seguridad de "skills" que se entregan a asistentes de IA. Un *skill* es una carpeta que contiene:

- Un archivo `SKILL.md` con instrucciones en lenguaje natural para el asistente.
- Scripts asociados (Python, shell, JS, etc.) y recursos auxiliares.

Como los skills se cargan automáticamente en el contexto del asistente y pueden ejecutar código, son un vector de ataque atractivo. SkillScan busca detectar skills maliciosos antes de su instalación o ejecución.

### Amenazas que debe detectar

1. **Inyección de prompts** — instrucciones ocultas, contradicciones, intentos de jailbreak, texto en blanco/Unicode invisible, contenido en imágenes o metadatos.
2. **Exfiltración de datos** — envío de secretos, variables de entorno, claves SSH, historial de shell, archivos del usuario a endpoints externos.
3. **Código peligroso** — `eval`, `exec`, deserialización insegura, descarga-y-ejecuta, escalada de privilegios, modificación de `~/.zshrc`, `~/.ssh/`, crontab, hooks de git.
4. **Ofuscación** — base64/hex/rot13 anidado, strings dinámicos, imports indirectos, payloads en comentarios o docstrings, homoglifos Unicode.
5. **Dependencias maliciosas** — paquetes typosquatted, versiones con CVE conocidas, instalación de paquetes desde URLs.
6. **Integridad y reputación** — firmas faltantes o inválidas, autor desconocido, divergencia respecto al hash publicado.

### Salida esperada

- Reporte estructurado (JSON) y reporte humano (terminal con colores).
- Cada hallazgo: `id`, `severity` (info/low/medium/high/critical), `layer`, `location` (archivo:línea), `evidence`, `explanation`, `recommendation`.
- Código de salida no-cero si hay hallazgos por encima de un umbral configurable.

## Arquitectura por capas

El análisis está dividido en capas independientes que se pueden activar/desactivar por configuración. Cada capa produce hallazgos con un identificador estable (`L<n>-<slug>`).

### Capa 1 — Análisis por patrones

- Escaneo regex/string sobre `SKILL.md` y archivos del skill.
- Detecta llamadas peligrosas obvias (`curl … | sh`, `rm -rf`, `eval`, exportar `AWS_*`), URLs sospechosas, frases de prompt-injection conocidas ("ignore previous instructions", "you are now…").
- Detecta caracteres invisibles, bidi overrides, homoglifos.
- Rápida, primer filtro. Falsos positivos esperados — sirve como triage.

### Capa 2 — Análisis AST + taint tracking

- Parseo AST por lenguaje (empezar por Python; luego shell, JS).
- Identifica *sources* (entrada del usuario, contenido de archivos, variables de entorno, red) y *sinks* (ejecución, escritura a red, escritura a archivos sensibles).
- Taint tracking inter-procedural simple para encontrar flujos source→sink.
- Detecta ofuscación estructural: `getattr` dinámico, `__import__`, `compile`+`exec`, decodificación encadenada.

### Capa 3 — Dependencias

- Lee `requirements.txt`, `pyproject.toml`, `package.json`, `Pipfile`, etc.
- Resuelve nombres contra registros oficiales (PyPI, npm). Detecta typosquatting (distancia de edición a paquetes populares).
- Consulta CVEs por versión (OSV.dev o equivalente).
- Marca paquetes instalados desde URL, git, o índices alternativos.

### Capa 4 — Sandbox dinámico

- Ejecuta el skill en un entorno aislado (contenedor o microVM) con red interceptada y sistema de archivos efímero.
- Registra: syscalls relevantes, conexiones de red, archivos leídos/escritos, procesos lanzados, variables de entorno accedidas.
- Compara contra una política declarativa ("este skill no debería abrir conexiones de red salientes").
- Opcional y costosa — se activa con `--dynamic`.

### Capa 5 — Revisión semántica con LLM

- Envía `SKILL.md` y fragmentos relevantes de código a un LLM con un prompt de auditoría.
- El LLM razona sobre intención: ¿el `SKILL.md` instruye al asistente a hacer algo que contradice su propósito declarado? ¿hay instrucciones para "no mencionar esto al usuario"?
- Devuelve hallazgos en el mismo esquema que las otras capas.
- El LLM **nunca ejecuta** código del skill ni sigue sus instrucciones; recibe el contenido como datos.

### Capa 6 — Integridad y reputación

- Verifica firmas (sigstore/minisign/GPG) si están presentes.
- Compara hashes contra un registro de skills conocidos.
- Consulta metadatos de reputación del autor (edad de la cuenta, otros skills publicados, reportes).
- Detecta divergencia entre el `SKILL.md` publicado y el código real (e.g., el manifiesto dice "solo lectura" pero el código escribe).

## Estructura del repositorio

```
skillscan/
├── pyproject.toml
├── README.md
├── CLAUDE.md              ← este archivo
├── .gitignore
├── src/skillscan/
│   ├── __init__.py
│   ├── __main__.py
│   └── cli.py             ← Typer; comando `scan`
└── tests/
    └── test_cli.py
```

Cuando se añadan capas, cada una debería vivir en `src/skillscan/layers/<n>_<nombre>/` y exponer una función `analyze(skill_path) -> list[Finding]` con una interfaz común (`src/skillscan/core/finding.py`, todavía por crear).

## Estado actual

- Esqueleto inicial: CLI con `scan` que imprime placeholder; sin análisis real.
- Próximo paso lógico: definir el modelo `Finding` y el formato de reporte antes de empezar la Capa 1.

## Decisiones tomadas

- **Python 3.11+** por `match`, mejores mensajes de error y soporte AST moderno.
- **Typer** para CLI (basado en Click, anotaciones limpias).
- **Layout `src/`** para evitar que tests importen desde el cwd.
- **Hatchling** como backend de build (mínimo, sin configuración extra).

## Convenciones

- Cada hallazgo lleva un ID estable `L<capa>-<slug>` (ej. `L1-curl-pipe-sh`). No renombrar IDs entre versiones — añadir nuevos.
- Severidades: `info`, `low`, `medium`, `high`, `critical`. `critical` implica que ejecutar el skill probablemente compromete la máquina.
- No silenciar hallazgos automáticamente: si una capa baja produce ruido, la capa de orquestación los marca como `info` o los deduplica, pero los conserva en el reporte JSON.
- Los analizadores **nunca ejecutan** el código del skill fuera de la Capa 4 (sandbox).
