# Правила проекта (ссылки на источник правды Claude Code)

Единственный источник правды для правил и скиллов — `CLAUDE.md`, `.claude/rules/` и `.claude/skills/`.
При добавлении новых скиллов или правил по запросу пользователя создавай их в структуре `.claude/` (`CLAUDE.md`, `.claude/rules/<name>.md`, `.claude/skills/<name>/SKILL.md`), а сюда подключай только через `@[...](...)`-импорты. Новые скиллы в `.claude/skills/` подхватываются автоматически через `.agents/skills.json`.

@[CLAUDE.md](CLAUDE.md)

@[Правила Rust](.claude/rules/rust.md)

@[Правила Web UI](.claude/rules/web.md)

@[Правила задач и релизов](.claude/rules/issues.md)
