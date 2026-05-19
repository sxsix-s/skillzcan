# SkillScan

Análisis de seguridad para *skills* de asistentes de IA. SkillScan inspecciona una carpeta con `SKILL.md` y scripts asociados y reporta riesgos: inyección de prompts, exfiltración de datos, código peligroso, ofuscación, dependencias maliciosas y problemas de integridad.

## Instalación (desarrollo)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Uso

```bash
skillscan scan ./ruta/al/skill
```

Por ahora el comando solo imprime un placeholder: el análisis real se irá añadiendo por capas (ver `CLAUDE.md`).

## Desarrollo

```bash
pytest          # tests
ruff check .    # lint
ruff format .   # formato
```

## Arquitectura

SkillScan analiza en seis capas independientes (patrones → AST/taint → dependencias → sandbox dinámico → revisión LLM → integridad). El diseño completo está en [`CLAUDE.md`](./CLAUDE.md).

## Licencia

MIT.
# skillzcan
