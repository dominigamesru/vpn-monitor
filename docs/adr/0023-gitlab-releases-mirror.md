---
status: accepted
---
# Зеркало релизов в публичном GitLab (только бинари и заметки)

Помимо GitHub Releases ([ADR 0004](0004-delivery-github-releases.md), [ADR 0018](0018-release-assets-and-latest.md)), каждый релиз автоматически зеркалируется в публичный репозиторий на корпоративном GitLab (по умолчанию `https://gitlab.dominigames.com/vpn-monitor-public/releases`, задаётся переменной `GITLAB_RELEASE_REPO_URL`).

## Как устроено
- В ветке `main` GitLab-репозитория лежит только `README.md` — **исходный код приложения в GitLab не пушится**.
- Файлы релиза (`domini-vpn-monitor-X.Y.Z-windows-x64.exe`, `settings.json`) загружаются в **GitLab Generic Package Registry** (`packages/generic/vpn-monitor/<version>/<filename>`).
- Поверх них создаётся **GitLab Release** `vX.Y.Z` с релиз-ноутсами (`dist/notes.md`) и прямыми ссылками на бинари (`assets.links`, `link_type: "package"`).
- Каналы обновлений (`latest` и `beta`) хранят файл `latest.version` в пакетах `packages/generic/vpn-monitor/latest/latest.version` и `.../beta/latest.version` (обновляются из `release.yml` и `promote.yml`).
- Единый скрипт [scripts/gitlab_release.py](../../scripts/gitlab_release.py) используется в CI (`publish`, `promote`) и локально для переноса исторических релизов (`sync-github`) и проверки токена (`check-token`).

## Смена пути репозитория
Чтобы перенести зеркало, например, на `https://gitlab.dominigames.com/vpn-monitor-public/vpn-monitor`:
1. В GitLab открыть **Settings → General → Advanced → Change path** именно у репозитория `vpn-monitor-public/releases` (не трогая `vpn-monitor-public/vpn-monitor-sample`, откуда старые и текущие копии приложения качают `sample_1mb.bin`).
2. Обновить Repository Variable `GITLAB_RELEASE_REPO_URL` в GitHub Actions и локальный `.env`.

## Напоминание о сроке действия токена
- Текущий `GITLAB_RELEASE_TOKEN` действует **до 30 ноября 2027 года**.
- Права: scope `api`, роль `Maintainer` в проекте зеркала.
- Страница перевыпуска: `GITLAB_RELEASE_RENEW_TOKEN_URL` (по умолчанию `https://gitlab.dominigames.com/admin/users/vpn-monitor/impersonation_tokens`).
- Если релиз в GitHub Actions падает на шаге зеркалирования с HTTP 401/403 (истёк или заблокирован токен), сам GitHub Release уже опубликован и автообновление сотрудников не ломается, а CI выводит `::error::` со ссылкой на expand-секцию паспорта в Confluence (`#ITТрейприложениеDominiVPNMonitor-gitlab-release-token`).
