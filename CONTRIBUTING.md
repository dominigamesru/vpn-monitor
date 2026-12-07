# Участие в разработке Domini VPN Monitor

Основные инструкции по сборке, архитектуре и тестам — в [DEVELOPMENT.md](DEVELOPMENT.md).
Термины предметной области — в [GLOSSARY.md](GLOSSARY.md), правила работы — в [CLAUDE.md](CLAUDE.md) и [.claude/rules/issues.md](.claude/rules/issues.md).

## Порядок внесения изменений

1. **Задача в GitHub Issues:** любая фича, доработка или исправление начинается с Issue по шаблону (5 секций: «Для чего», «Контекст», «Критерии приёмки», «Релиз и исправления», «Запрос пользователя»). Удобный инструмент — `python scripts/github_issues.py`.
2. **Ветка:** создавайте ветку от `main` с именем `feature/<N>-<slug>` или `fix/<N>-<slug>` (принудительный push запрещён).
3. **Коммиты:** используйте [Conventional Commits](https://www.conventionalcommits.org/) со ссылкой на номер задачи, например `feat(diag): add NRPT snapshot (#2)` или `fix(ui): keep header single-line (#1)`.
4. **Обратная совместимость:** все JSON-форматы (`settings.json`, `user.json`, ответы API, метрики) и имена релизных файлов должны оставаться обратно совместимыми.
5. **Проверки перед PR:**
   - `cd app && cargo fmt && cargo test`
   - `cd app && cargo clippy --all-targets -- -D warnings`
   - при правках веб-интерфейса: `python scripts/screens.py` (CI проверяет актуальность `docs/screens.html`)
6. **Pull Request:** заполните секции «Что было», «Что сделано» (с `Closes #N` / `Refs #N`) и «Проверка».
7. **Приватность:** репозиторий публичный — никогда не коммитьте секреты, токены, ПДн сотрудников, внутренние IP-адреса и сырые диагностические пакеты.
