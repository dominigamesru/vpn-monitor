---
status: accepted (дополняет ADR 0004 и ADR 0018)
---
# Поставка и автообновление релизов через публичный GitLab (без исходников)

Начиная с `v0.14.0`, единственным источником обновлений и ссылок на релизы для приложения становится публичный репозиторий на корпоративном GitLab (`https://gitlab.dominigames.com/vpn-monitor-public/releases`, постоянный ID проекта `218`, задаётся переменной `GITLAB_RELEASE_REPO_URL`). Все ссылки на GitHub из приложения убраны, что позволяет перевести GitHub-репозиторий исходников в приватный режим после переезда установленных копий с `0.13.0` на `0.14.0`.

## Как устроено
- В ветке `main` GitLab-репозитория лежит только `README.md` — **исходный код приложения в GitLab не пушится**.
- Файлы релиза (`domini-vpn-monitor-X.Y.Z-windows-x64.exe`, `settings.json`) загружаются в **GitLab Generic Package Registry** с версией пакета `vX.Y.Z` (`packages/generic/vpn-monitor/vX.Y.Z/<filename>`), а каналы обновлений — в `packages/generic/vpn-monitor/latest/latest.version` и `.../beta/latest.version`.
- Такая раскладка 1-в-1 повторяет контракт `update.rs` (`{base}/latest/latest.version`, `{base}/v{ver}/settings.json`, `{base}/v{ver}/{asset}`).
- В `app/config/settings.json` в `release_base_url` записан числовой ID проекта (`https://gitlab.dominigames.com/api/v4/projects/218/packages/generic/vpn-monitor`), поэтому переименование пути проекта в GitLab (`releases` → `vpn-monitor`) **не сломает** ни одну установленную копию приложения.
- Поверх пакетов создаётся **GitLab Release** `vX.Y.Z` с релиз-ноутсами (`dist/notes.md`) и прямыми ссылками на бинари (`assets.links`, `link_type: "package"`).
- Единый скрипт [scripts/gitlab_release.py](../../scripts/gitlab_release.py) используется в CI (`publish`, `promote`) и локально (`sync-github`, `check-token`).

## Безопасное закрытие GitHub в приват
- Релиз `v0.14.0` публикуется одновременно на GitHub (чтобы установленные копии `0.13.0` сами обновились на `0.14.0`) и в GitLab.
- После того как парк сотрудников переедет на `v0.14.0+` (все обновления идут только с GitLab), репозиторий на GitHub можно закрывать в приват. `upgrade_test.py` и `release.yml` тоже читают `latest.version` и прошлые релизы из публичного GitLab.

## Смена пути репозитория
Чтобы перенести зеркало, например, на `https://gitlab.dominigames.com/vpn-monitor-public/vpn-monitor`:
1. В GitLab открыть **Settings → General → Advanced → Change path** именно у репозитория `vpn-monitor-public/releases` (не трогая `vpn-monitor-public/vpn-monitor-sample`, откуда старые и текущие копии приложения качают `sample_1mb.bin`).
2. Обновить Repository Variable `GITLAB_RELEASE_REPO_URL` в GitHub Actions и локальный `.env`.

## Напоминание о сроке действия токена
- Текущий `GITLAB_RELEASE_TOKEN` действует **до 30 ноября 2027 года**.
- Права: scope `api`, роль `Maintainer` в проекте зеркала.
- Страница перевыпуска: `GITLAB_RELEASE_RENEW_TOKEN_URL` (по умолчанию `https://gitlab.dominigames.com/admin/users/vpn-monitor/impersonation_tokens`).
- Если релиз в GitHub Actions падает на шаге зеркалирования с HTTP 401/403 (истёк или заблокирован токен), сам GitHub Release уже опубликован и автообновление сотрудников не ломается, а CI выводит `::error::` со ссылкой на expand-секцию паспорта в Confluence (`#ITТрейприложениеDominiVPNMonitor-gitlab-release-token`).
