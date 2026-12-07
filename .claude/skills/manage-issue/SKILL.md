---
name: manage-issue
description: Ведение задач VPN Monitor в GitHub Issues (dominigamesru/vpn-monitor) — создание карточки с 5 секциями и запросом as-is, привязка обезличенных ресерчей и HTML-прототипов, фиксация путей новых документов (--kind docs), связывание задач и закрытие с версией релиза. Загружать в начале любой задачи/фичи/багфикса и при обновлении/закрытии Issue.
---

# Ведение задач через GitHub Issues (`manage-issue`)

Каждая задача в `dominigamesru/vpn-monitor` проводится через GitHub Issues при помощи `scripts/github_issues.py` (по единому IT Стандарту проектов-утилит, Confluence `46499675`).

## Приватность публичного репозитория (обязательно!)
`dominigamesru/vpn-monitor` — **публичный репозиторий**. Перед публикацией любого Issue или комментария:
- **Запрещено:** секреты/токены, ссылки VPN-подписок (`vless://`, `vmess://` и т. п.), ФИО/логины/email сотрудников, внутренние IP (`172.20.x.x`), номера и ссылки внутренних тикетов Jira (`ITS-*`) и приватного GitLab, сырые логи/бандлы сотрудников.
- `scripts/github_issues.py` автоматически проверяет текст и блокирует публикацию при обнаружении таких паттернов.
- Личные разборы тикетов сотрудников ведутся только в Jira Service Desk (скилл `triage-ticket`). В GitHub Issues идут обезличенные кейсы, исследования, спецификации и HTML-прототипы.

## 1. На старте задачи — создать Issue

```bash
python scripts/github_issues.py whoami
python scripts/github_issues.py create \
  --title "Краткое понятное название задачи" \
  --why "Зачем это нужно пользователю или администратору" \
  --context "Технический контекст, модули и ограничения" \
  --acceptance "- Критерий 1\n- Критерий 2" \
  --asis-file reports/issue_asis.txt \
  --attach-link "Ресерч=docs/research/example.md"
```

Карточка автоматически получает 5 обязательных секций:
1. `## Для чего (смысл)`
2. `## Контекст (описание)`
3. `## Критерии приёмки`
4. `## Релиз и исправления`
5. `## Запрос пользователя (as-is)` — дословная (обезличенная при наличии ПДн) цитата пользователя.

Ветку для работы именуйте `feature/<N>-<slug>` или `fix/<N>-<slug>` (ветки `chore/*` не использовать).

## 2. По ходу работы — цитаты, ресерчи, документы и связи

- **Новое уточнение / цитата пользователя по ходу задачи** — дописать в `## Запрос пользователя (as-is)`:
  ```bash
  python scripts/github_issues.py update <N> --append-asis-file reports/quote.txt --quote-label "уточнение скоупа"
  ```
- **Новые и обновлённые документы** (путь к файлу + коротко «что внутри и зачем»):
  ```bash
  python scripts/github_issues.py comment <N> --kind docs --body-file reports/docs_comment.md
  ```
- **Ключевые решения, находки, развилки:**
  ```bash
  python scripts/github_issues.py comment <N> --kind decisions --body-file reports/decisions.md
  ```
- **Отработка замечаний пользователя:**
  ```bash
  python scripts/github_issues.py comment <N> --kind feedback --body-file reports/feedback.md
  ```
- **Связать родственные или зависимые задачи:**
  ```bash
  python scripts/github_issues.py link <N> --to <M> --kind relates
  ```
  Доступные типы: `relates`, `blocks`, `blocked-by`.
- **Ресерчи, сводные таблицы, HTML-прототипы:** сохранять обезличенные файлы в `docs/research/`, `docs/specs/` или `docs/prototypes/` и прикладывать ссылки на них в карточке Issue (`--attach-link` или комментарий `--kind docs`).

## 3. Коммиты, PR, `CHANGELOG.md` и закрытие после релиза

1. **Коммиты (Conventional Commits):** указывать номер задачи в каждом коммите, например `feat(diag): collect happd.log and NRPT snapshot (#2)`.
2. **PR в `main`:** заполнять 3 секции («Что было / Что сделано / Проверка») и указывать `Closes #N` (или `Refs #N`).
3. **`app/CHANGELOG.md`:** у каждого пункта (и для пользователей, и в `### Технически`) ставить ссылку на задачу:
   ```markdown
   - **Короткая суть для человека.** Что изменилось ([Задача #2 — Глубокая диагностика VPN-клиентов](https://github.com/dominigamesru/vpn-monitor/issues/2)).
   ```
4. **После публикации релиза** обновить секцию `## Релиз и исправления` и закрыть задачу:
   ```bash
   python scripts/github_issues.py update <N> \
     --release-info "- Выпущено в релизе: \`v0.18.0\`\n- Исправления багов: —" \
     --close
   ```
   Если позже вышел багфикс по уже закрытой задаче — дописать версию хотфикса в `--release-info` и оставить комментарий `--kind release`.
