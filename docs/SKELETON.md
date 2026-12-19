# SKELETON — карта MK MG

Структурная карта до широкого поиска. Код прав, скелет чинить. Обновлять перед push (чеклист в конце).

## Пакет `mkmg` (импорт `gw`, `src/gw/`)

| Файл | Роль |
| --- | --- |
| `__init__.py` | `__version__` из метаданных пакета |
| `config.py` | конфиг до старта из env (`/etc/mkmg/mkmg.env`): БД, веб host/port (только loopback до этапа 5), каталог данных |
| `gwid.py` | `new_gw_id()` / `is_gw_id()` — идентификатор письма `gw-…` (время + случайная часть) |
| `i18n.py` | каталог строк: английский = msgid, русский перевод; `tr(msgid, lang)`; `CODE_MSGIDS` — строки CLI |
| `db/engine.py` | engine (pool_pre_ping), сессии, `ping()`, `upgrade_to_head()` (Alembic) |
| `db/models.py` | таблицы: `messages`, `recipients`, `settings`, `audit` |
| `migrations/` | Alembic: `env.py`, `versions/0001_initial.py` |
| `settings/registry.py` | реестр настроек `SettingDef` (подпись/пояснение msgid, тип, единицы, мин/макс, выбор, дефолт) |
| `settings/service.py` | `SettingsService.get/set/all/is_default/stored_invalid`; set → проверка диапазона и порядка (`ORDERED_GROUPS`: пороги спама low ≤ mid ≤ high) + аудит |
| `web/app.py` | FastAPI: `GET /health` → 200 / 503 (БД) |
| `cli.py` | `mkmg db upgrade`, `settings list/get/set`, `health`, `web` |

## Настройки (реестр)

`ad.cache_ttl_seconds` 300 с · `check.timeout_seconds` 60 с · `quarantine.retention_days` 7 дн · `spam.threshold_low/mid/high` 3/5/10 · `ui.default_language` en (en/ru).

## Эндпоинты

| Где | Что |
| --- | --- |
| `127.0.0.1:8600` `GET /health` | `{status, version, component: web, db}`; 503 при недоступной БД |

## Развёртывание

| Путь | Что |
| --- | --- |
| `scripts/install.sh --wheel …` | пакеты (только недостающие), PostgreSQL, пользователь `mkmg`, роль/БД, env, релиз на каждый wheel `releases/<версия>-<sha12>` (venv на месте, маркер sha256 последним), `db upgrade`, юнит (рядом или `../deploy/systemd`), health, откат симлинка на прошлую версию с проверкой health |
| `scripts/uninstall.sh [--purge]` | снять своё; `--purge` — БД, данные, конфиг, пользователь |
| `deploy/systemd/mkmg-web.service` | юнит веба |
| `/opt/mkmg/releases/<версия>-<sha12>/venv`, `/opt/mkmg/current` | код (хранятся текущий, предыдущий и 2 новейших) |
| `/etc/mkmg/mkmg.env`, `/var/lib/mkmg` | конфиг до старта, данные |

## Инструменты

`tools/verify.ps1` (ruff + pytest; стендовый `scripts/verify.sh` — с 1b, `.venv` на Python 3.12 через uv) · `tools/package.ps1` (wheel + скрипты в `dist/`) · `tools/deploy-stand.ps1` (выкладка на `ssh stand` + проверка соседей) · `tools/graphify.ps1`.

## ADR

`docs/adr/README.md` — 0001…0009.

## Чеклист обновления перед push

Новый модуль/путь · таблица или миграция · эндпоинт · настройка в реестре · скрипт · ADR → строка здесь.