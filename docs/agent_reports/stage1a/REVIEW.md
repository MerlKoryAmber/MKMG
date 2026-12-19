# REVIEW: этап 1a (каркас)

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage1a.md`.
Предмет: ветка `feature/stage1a-skeleton`, коммит `54810a5` (`feat: этап 1a — каркас (БД, реестр настроек, /health, CLI, install)`), diff против `main` (`18d1088`).
Время: 19.12.2026, 20:02 МСК.
Код не правился (мутации — временно, затем `git checkout -- <файл>`), коммит не делался, стенд не трогался. Создан только этот файл.

## Команды и сырые числа

- `git show --stat 54810a5`: **35** файлов, **1250** insertions, **15** deletions; дата коммита `2026-12-19 19:55:25 +0300`. `HEAD` = `54810a5111c717cf0c46fdad44e84a010a2a850f`. `main` = `18d1088`.
- `git diff main...HEAD --stat`: те же 35 файлов, 1250+/15−. Ветка не запушена.
- `git status` до отчёта: чисто, кроме неотслеживаемого `docs/cursor/TASK-cursor-review-stage1a.md`.
- `tools\verify.ps1`: ruff «All checks passed»; pytest **30 passed**, 1 warning (`StarletteDeprecationWarning` про httpx/testclient), 3.23 с; `VERIFY: OK`. После мутаций повтор: снова **30 passed**, `VERIFY: OK`.
- Мутации (каждая — правка → pytest → `git checkout -- <файл>`):
  1. `SettingDef.coerce`: сняты проверки `min`/`max` → **4 failed, 26 passed**. Упали `test_out_of_range_rejected_and_nothing_written` (`retention_days` 0 и 366, `spam.threshold_high` 101) и `test_corrupt_stored_value_falls_back_to_default` (`99999 == 60`).
  2. `SettingsService.set`: убрана запись `Audit` → **1 failed, 29 passed**. Упал `test_change_is_audited_with_old_and_new` (`[]` вместо двух строк было/стало).
  3. `/health`: код 503 заменён на 200 → **1 failed, 29 passed**. Упал `test_health_reports_db_down_with_503` (`200 == 503`).
- После отката: `git diff HEAD` пустой; в индексе/дереве только прежний неотслеживаемый ТЗ. Дерево исходников чистое.
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → код **0**; `-n scripts/uninstall.sh` → код **0**.
- `git check-attr`: `scripts/*.sh`, `src/gw/cli.py`, `deploy/systemd/mkmg-web.service` → `text: set`, `eol: lf`.
- Навигация: `tools\graphify.ps1 query "settings registry coerce min max audit health ping"`; `path SettingsService.set → Audit`. В конце ТЗ: `graphify.ps1 update .` (371 узел, 472 ребра).
- Поиск: `rg` по секретам, IP, `firewall`/`--reload`/`network-online`, `alert`/`confirm`/`prompt`, таблицам и настройкам.

Стенд в этой проверке не открывался. Факты выкладки — только из handoff/CHANGELOG, не перепроверялись по SSH.

---

## Находки

### критично

Нет. На 1a приёма SMTP нет; потери письма / 550 вместо 450 в коде пути письма нет. Секретов и IP стенда в коде/тестах/install нет.

### важно

1. **Откат симлинка на первой установке опирается на `readlink -f` по ещё несуществующему `current`**  
   `scripts/install.sh:87-88`, `scripts/install.sh:108-109`  
   Суть: `PREV="$(readlink -f "$PREFIX/current" 2>/dev/null || true)"` вызывается **до** `ln -sfn`. У GNU `readlink -f` отсутствующий последний компонент не даёт ошибку: печатается канонический путь и код 0. На первой установке `current` ещё нет → `PREV=/opt/mkmg/current` (не пусто) и `PREV != REL`. Если `/health` не поднялся, условие отката истинно и выполняется `ln -sfn /opt/mkmg/current /opt/mkmg/current` — симлинк сам на себя, служба не стартует. Задуманный откат «нечего откатывать» не срабатывает: проверка `[[ -n "$PREV" ]]` при GNU `readlink -f` почти никогда не ложна.  
   Доказано: чтение `install.sh`; локально Git Bash `readlink -f` на несуществующий `…/current` напечатал путь и код **0**. Поведение GNU coreutils на AlmaLinux то же. Успешная выкладка на стенде этот путь не задела (health прошёл).  
   Предлагаю: запоминать предыдущую цель только если `current` — симлинк (`readlink` без `-f`, либо `[[ -L … ]]`); пустой PREV на первой установке; при провале health не оставлять битый `current`.

2. **Повторный install той же версии не ставит новый wheel**  
   `scripts/install.sh:79-84`, `scripts/install.sh:2`  
   Суть: релиз собирается только если нет `$REL/venv/bin/mkmg`. Каталог = версия из имени wheel (`0.1.0`). Повтор с новым wheel той же версии пропускает venv/pip, переключает тот же `current`, гоняет `db upgrade` и health старого кода, пишет `OK 0.1.0`. Комментарий обещает «safe to run again for an update». Откат при том же `REL` тоже не сработает (`PREV != REL` ложно).  
   Доказано: чтение условия; `VERSION` берётся из basename wheel (`:27`). Идемпотентность «те же биты» этим закрыта; обновление без bump версии — нет.  
   Предлагаю: либо всегда пересобирать venv из переданного wheel, либо сравнивать хеш wheel и отказываться/переустанавливать при отличии; в комментарии явно: обновление только со сменой версии.

3. **`install.sh` берёт юнит из своего каталога; в `scripts/` файла `mkmg-web.service` нет**  
   `scripts/install.sh:23`, `scripts/install.sh:95`, `docs/SKELETON.md:35`, `PLAN.md:356`, `.cursor/rules/install-ready.mdc:8`  
   Суть: `HERE` — каталог скрипта; юнит ставится как `$HERE/mkmg-web.service`. В репозитории юнит лежит в `deploy/systemd/mkmg-web.service`. `tools/package.ps1` копирует его рядом с `install.sh` в `dist/`, и README запускает install из dist — этот путь согласован. `bash scripts/install.sh --wheel …` (как в PLAN/SKELETON/install-ready) доходит до `install … mkmg-web.service` уже после пользователя, БД, venv и смены `current`, затем падает из‑за отсутствия файла. На общем стенде это частичная установка.  
   Доказано: в `scripts/` только `install.sh` и `uninstall.sh`; `package.ps1` копирует юнит в dist; `deploy-stand.ps1` ставит из dist. Стенд в этой проверке не гонялся.  
   Предлагаю: искать юнит в `$HERE` и в `$HERE/../deploy/systemd/`; либо в docs явно: установка только из `dist/mkmg-<ver>/`.

### мелочь

4. **В README сломан markdown-забор установки**  
   `README.md:18`  
   Суть: после блока bash стоит `` ```n `` вместо закрывающих `` ``` ``. Дальше «Карта кода» и ссылки визуально внутри/после сломанного блока.  
   Доказано: чтение файла.  
   Предлагаю: закрыть блок обычным `` ``` ``.

5. **Статус этапа в README и handoff расходится**  
   `README.md:5`, `docs/handoff/CURRENT.md:5`  
   Суть: README — «РЕАЛИЗОВАНО НО НЕ ПРИНЯТО»; CURRENT — «В РАБОТЕ → на проверке Cursor». Для момента проверки вернее CURRENT.  
   Предлагаю: один статус до приёмки человеком.

6. **PLAN.md этапа 1a всё ещё пишет «порты добавлением в firewalld»**  
   `PLAN.md:356`, `docs/adr/0009.md:9`, `scripts/install.sh:7`  
   Суть: код и ADR-0009 на 1a firewalld не трогают; 8600 наружу не открывается. Формулировка 1a в плане осталась общей («порты добавлением…»), рядом верно сказано, что 25/26 не открываются. Исполнитель по PLAN может решить, что 1a обязан открыть порт.  
   Доказано: в `install.sh`/`uninstall.sh` нет `firewall-cmd`.  
   Предлагаю: в чеклисте 1a явно: firewalld не трогать; свои порты — с 1b (`--add-port`, без `--reload`).

7. **Адрес веба не зафиксирован на loopback; `mkmg health` ходит на `MKMG_WEB_HOST` из env**  
   `src/gw/config.py:39`, `src/gw/cli.py:64-66`, `src/gw/cli.py:83`  
   Суть: дефолт и install пишут `127.0.0.1`. `config.load` принимает любой `MKMG_WEB_HOST`; uvicorn слушает его; CLI health строит URL из того же поля. Комментарий CLI говорит «local, fixed scheme» — схема `http` фиксирована, хост нет. С штатным env CLI наружу не ходит. После правки env веб может слушать не только localhost, health уйдёт на этот хост.  
   Доказано: чтение `config.py`/`cli.py`; тест проверяет только дефолт `127.0.0.1`.  
   Предлагаю: на 1a отвергать host кроме loopback; `mkmg health` всегда на `127.0.0.1` (или явно разрешённый loopback).

8. **`uninstall.sh --purge` не снимает БД и роль, если PostgreSQL не active**  
   `scripts/uninstall.sh:23-29`  
   Суть: `dropdb`/`dropuser` только при `systemctl is-active postgresql`. Иначе каталоги и пользователь `mkmg` удаляются, база `mkmg` и роль остаются. Кластер PostgreSQL скрипт не трогает — это верно.  
   Доказано: чтение скрипта.  
   Предлагаю: если кластер на месте — стартовать только проверку `psql`/drop, не удаляя пакет; либо явно писать, что без живого postgresql БД остаётся.

9. **`recipients.status`: default есть в модели, в миграции нет**  
   `src/gw/db/models.py:47`, `src/gw/migrations/versions/0001_initial.py:40`  
   Суть: ORM default `"pending"`. Alembic: `nullable=False` без `server_default`. `test_migration_head_matches_models` сверяет только имена колонок. Вставка SQL без `status` на PostgreSQL упадёт. На 1a писем ещё нет.  
   Предлагаю: `server_default='pending'` в 0001 или убрать ORM default до появления записи писем.

10. **Строки CLI вне каталога en/ru**  
    `src/gw/cli.py:45`, `src/gw/cli.py:73`  
    Суть: `(* — changed from default)` и `web not reachable at …` не проходят через `tr`. Подписи настроек переведены; тест каталога CLI-строки не покрывает. Консоль — этап 5; на 1a CLI — штатный интерфейс настроек.  
    Предлагаю: вынести в каталог либо явно пометить CLI 1a как английский служебный вывод.

11. **Пороги спама low/mid/high не связаны**  
    `src/gw/settings/registry.py:72-88`  
    Суть: каждый порог 0…100 независимо. Можно сохранить low=50 при high=10. На 1a правила не считаются; PLAN.md §5.4 задаёт 3/5/10 как стартовый набор.  
    Предлагаю: на `set` проверять low ≤ mid ≤ high либо отложить до этапа 3 и записать это.

12. **`scripts/verify.sh` из PLAN.md §4 нет**  
    `PLAN.md:128`, `tools/verify.ps1`  
    Суть: план: локальный гейт `tools/verify.ps1` и стендовый `scripts/verify.sh`. На 1a есть только ps1. Чеклист 1a требует `verify.ps1` — он есть.  
    Предлагаю: добавить `scripts/verify.sh` или в SKELETON/плане пометить, что стендовый гейт позже.

13. **После отката install не проверяет health предыдущей версии**  
    `scripts/install.sh:108-111`  
    Суть: симлинк возвращается, `systemctl restart`, сразу `journalctl` и код 1. Не видно, поднялась ли старая версия.  
    Предлагаю: тот же цикл curl `/health` после отката; в лог — успех/провал отката.

14. **ADR-0009 помечен «принято» до приёмки этапа**  
    `docs/adr/0009.md:3`  
    Суть: статус «принято», в скобках — приёмка вместе с этапом. Этап 1a человеком не принят.  
    Предлагаю: «черновик / к приёмке этапа 1a», пока владелец не принял.

15. **`is_default` истинно только при отсутствии строки; битое значение в БД CLI помечает как изменённое, а `get` отдаёт дефолт**  
    `src/gw/settings/service.py:24-32`, `src/gw/cli.py:40-42`  
    Суть: для почтового пути дефолт при порче — верно (есть тест). CLI `list` ставит `*`, значение печатает дефолтное; пометки «invalid» нет (комментарий обещает это консоли этапа 5).  
    Предлагаю: до консоли — в CLI явно «stored value invalid, using default».

---

## Проверено, замечаний нет

Пункты ниже — то, что сошлось. Оговорки — в находках выше.

### 1. Соответствие PLAN/ADR

- Таблицы 1a (`PLAN.md` §7 / §8): миграция `0001` создаёт `messages`, `recipients`, `settings`, `audit`. Поля `messages`/`recipients` совпадают с минимумом §7. Остальные таблицы §7 на 1a не требуются.
- Реестр: дефолт в коде (`registry.py`), значение из БД, иначе дефолт (`SettingsService.get`); диапазон/choices в `coerce`; `set` пишет `audit` было/стало, кто, ключ. Настройки: `ad.cache_ttl_seconds` 300, `check.timeout_seconds` 60, `quarantine.retention_days` 7, спам 3/5/10, `ui.default_language` en. Совпадает с SKELETON и PLAN §5.4 / вопрос 7 (дефолт карантина).
- Язык: английский = msgid, русский в `gw.i18n.RU`; тест — все строки реестра есть в RU, пустых нет, сирот нет. Каталоги gettext `src/gw/web/i18n/` отложены до этапа 5 — так записано в `i18n.py` (отклонение от буквы PLAN §4.1 / ADR-0008 на каркасе CLI, не на консоли).
- `gw_id`: `gw-` + 22 символа Crockford base32, `new_gw_id` / `is_gw_id`, тесты формата, уникальности (2000 id), сортировки по времени.
- ADR-0009: peer по сокету, env `/etc/mkmg/mkmg.env`, веб `127.0.0.1:8600` в env install, wheel + `/opt/mkmg/releases`, Alembic при install, юнит без `network-online.target`. Совпадает с кодом (оговорка по host — находка 7).

### 2. Письмо не теряется / 450 / порча настройки

- Приёма нет; в `src/gw` нет ответов 550/450.
- `make_engine(..., pool_pre_ping=True)` — CLI settings и `mkmg web` идут через него.
- `ping()` ловит любое исключение и возвращает False; `/health` при этом 503, процесс не падает.
- `Wants=postgresql.service`, не `Requires`: веб может подняться при лежащей БД и отдать 503.
- Испорченное значение в БД → `get` ловит `ValueError`/`TypeError` и возвращает дефолт; тест `test_corrupt_stored_value_falls_back_to_default`. Ошибка самой БД в `get` не глотается (сессия бросит) — для будущего 450 это правильнее, чем маскировать обрыв дефолтом.

### 3. install.sh / uninstall.sh

- Пакеты: только отсутствующие из `postgresql-server python3 python3-pip`; `dnf upgrade` нет.
- firewalld не вызывается; `--reload` нет; порты 25/26 не слушаются и не открываются.
- Занятость порта 8600 (или `MKMG_WEB_PORT` из env): отказ, если порт слушает кто-то другой и `mkmg-web` не active.
- Идемпотентность каркаса: пользователь/роль/БД/env создаются только если нет; `db upgrade` повторно; `postgresql-setup --initdb` только без `PG_VERSION`. Оговорка про тот же номер версии — находка 2.
- Права: `/etc/mkmg` 750 root:mkmg, env 640, `/var/lib/mkmg` 700, код `chmod -R u=rwX,go=rX` (запись только владельцу root).
- `uninstall.sh` снимает юнит и `/opt/mkmg`; `--purge` — свои данные/роль/БД/пользователя; пакет и кластер PostgreSQL не удаляет (`uninstall.sh:7`, `:22-27`).
- Юнит: `After=network.target postgresql.service`, без `network-online.target`.
- `bash -n` обоих скриптов — код 0; LF.

### 4. Безопасность

- Секретов, пароля БД, ключей, bind DN в коде/install/тестах нет. URL БД без пароля.
- IP стенда в коде/скриптах/тестах нет; `127.0.0.1` — loopback. В CHANGELOG/handoff адрес стенда не записан как IP.
- Веб по умолчанию и в install env — `127.0.0.1`; порт 8600 в firewalld не открывается (ADR-0009).
- Юнит: `User=mkmg`, `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, `ProtectHome`, `ReadWritePaths=/var/lib/mkmg`, `MemoryMax=512M` — для 1a достаточно.
- SQL в install: имена роли/БД — литералы `mkmg`, не из argv.
- FastAPI: `docs_url`/`redoc_url`/`openapi_url` = None.
- `mkmg health` при штатном env — `http://127.0.0.1:<port>/health`. Оговорка — находка 7.
- Браузерных `alert`/`confirm`/`prompt` нет (консоли ещё нет).

### 5. Минимум хардкода

- Пороги, TTL AD, таймаут проверки, срок карантина, язык UI — в реестре, не размазаны по коду.
- До старта в env/коде: URL БД, host/port веба, каталог данных — ADR-0009.
- `8600`, timeout CLI health 5 с, `MemoryMax=512M`, 30 попыток health в install — bootstrap/эксплуатация узла, не продуктовые пороговые настройки почты.

### 6. Docs

- SKELETON описывает модули, эндпоинт `/health`, пути install, настройки реестра — совпадает с кодом (путь запуска install — находка 3).
- CHANGELOG 19.12.2026 МСК, версия 0.1.0, 30 тестов — совпало с прогоном.
- README: состав 1a, verify, dist/install; статус и забор — находки 4–5.
- Handoff: ветка, 0.1.0, проверка Cursor, запрет 25/26, соседи. Стенд Cursor не сверял.
- ADR-0009 в реестре `docs/adr/README.md`. Время в CHANGELOG/ADR/handoff — МСК.

---

## Итог проверки этапа 1a

Каркас собирается, гейт зелёный (ruff чисто, **30** тестов), три запрошенные мутации тесты ловят. Приёма почты нет; 25/26 и firewalld install не трогает; секретов нет. Мешают приёмке без следующего раунда три «важно» по install (откат первой установки, обновление той же версии, юнит не рядом со скриптом в `scripts/`). По PLAN.md §1.1 п. 5 этап не готов к «без критично и важно».

Находки: **критично 0**, **важно 3**, **мелочь 12**.

Мутации: (а) min/max — **4 failed / 26 passed**; (б) аудит — **1 failed / 29 passed**; (в) 503 — **1 failed / 29 passed**. Все три поломки тесты поймали. После отката дерево чистое, повторный verify — **30 passed**.

✅ Проверено автоматически: `git show --stat 54810a5` (35 файлов, 1250+/15−); `tools/verify.ps1` (ruff OK, pytest 30 passed); мутации (а)(б)(в) с сырыми числами и откатом; `bash -n` install/uninstall (0/0); `git check-attr` LF; graphify query/path и `update .`; чтение кода, скриптов, юнита, тестов, SKELETON/README/CHANGELOG/handoff/ADR-0009; поиск секретов/IP/firewalld/25/26/`network-online`/`alert|confirm|prompt`.

👀 Требует ручной проверки: стенд в этой проверке не открывался (health, соседи, права на ФС, идемпотентный повтор install — только по handoff Claude); откат первой установки (находка 1) на AlmaLinux глазами после искусственного провала health; запуск `scripts/install.sh` из git-дерева без dist (находка 3); допустим ли на 1a `MKMG_WEB_HOST` не loopback (находка 7).

---

# Раунд 2

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage1a-round2.md`.
Предмет: коммит `9576a09` (`fix: этап 1a — исправления по проверке Cursor р.1`), `git show 9576a09`. `HEAD` на момент проверки: `bf5bc0c` (docs ТЗ р.2 поверх `9576a09`).
Время: 19.12.2026, 20:10 МСК.
Код не правился (мутации — временно, затем `git checkout -- <файл>`), коммит не делался, стенд не трогался. Дописана только эта секция.

## Команды и сырые числа

- `git show --stat 9576a09`: **21** файл, **360** insertions, **36** deletions; дата коммита `2026-12-19 20:06:04 +0300`.
- `git status` до отчёта и после мутаций: `working tree clean`.
- `tools\verify.ps1`: ruff «All checks passed»; pytest **36 passed**, 1 warning (`StarletteDeprecationWarning` про httpx/testclient), 3.32 с; `VERIFY: OK`. Ожидание ТЗ (36) сошлось. После мутаций повтор: снова **36 passed**, 3.53 с, `VERIFY: OK`.
- Мутации (каждая — правка → pytest → `git checkout -- <файл>`):
  1. `SettingsService.set`: убран вызов `_check_order` → **1 failed, 35 passed**. Упал `test_thresholds_must_keep_order` (`DID NOT RAISE SettingError`, `tests/test_settings.py:80`).
  2. `config.load`: убрана проверка `LOOPBACK_HOSTS` → **3 failed, 33 passed**. Упали три параметра `test_config_rejects_non_loopback_host` (`0.0.0.0`, `192.0.2.10`, `::`; `DID NOT RAISE ValueError`).
  3. миграция `0001`: убран `server_default` у `recipients.status` → **1 failed, 35 passed**. Упал `test_recipient_status_has_server_default` (`NOT NULL constraint failed: recipients.status`).
- После отката: `git diff HEAD` пустой; хеш `0001_initial.py` совпал с `HEAD`. Дерево исходников чистое.
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → код **0**; `-n scripts/uninstall.sh` → код **0**.
- `git check-attr`: `scripts/install.sh`, `scripts/uninstall.sh`, `src/gw/cli.py`, `deploy/systemd/mkmg-web.service` → `text: set`, `eol: lf`.
- Навигация: `tools\graphify.ps1 query "install PREV rollback sha256 unit"` / `"SettingsService set check_order loopback server_default"`; `explain ._check_order()`; `path SettingsService.set → Audit`. В конце: `graphify.ps1 update .` (396 узлов, 509 рёбер).
- Локально: `config.load` принимает `127.0.0.1` / `::1` / `localhost`, отвергает `0.0.0.0`. `urlparse('http://::1:8600/health').port` → `ValueError`. Git Bash: на отсутствующий `current` `[[ -L ]]` ложно, `readlink -f` печатает путь; поиск юнита из `scripts/` находит `scripts/../deploy/systemd/mkmg-web.service`. `ln -sfn` в этом Git Bash симлинк не создал — поведение симлинков на AlmaLinux этим не доказано.

Стенд в этой проверке не открывался. Откат сломанной 0.1.99, пересборка по sha256, соседи — только по handoff Claude.

## Находки р.1: закрыта / частично / нет

### 1. Откат симлинка на первой установке — **закрыта**

`scripts/install.sh:97-98`, `scripts/install.sh:122-128`  
`PREV=""`; цель берётся только если `current` — симлинк (`[[ -L ]]` + `readlink` без `-f`). На первой установке `current` ещё нет → `PREV` пуст, отката на несуществующее нет; при провале health — `systemctl stop mkmg-web`. Проверено чтением; локально Git Bash подтвердил, что `readlink -f` на отсутствующий `current` по-прежнему печатает путь (поэтому отказ от `-f` нужен). Стенд не гонялся.

### 2. Повторный install той же версии не ставит новый wheel — **закрыта**

`scripts/install.sh:2-4`, `scripts/install.sh:86-92`  
sha256 wheel пишется в `$REL/.wheel.sha256`; при расхождении или отсутствии бинарника релиз пересобирается (`rm -rf` + venv + pip). Комментарий больше не обещает обновление без смены версии. Хвост той же правки — находка р.2 №2. Handoff: перевыкладка той же версии с новым wheel пересобрала релиз. Стенд Cursor не сверял.

### 3. Юнит не рядом с `scripts/install.sh` — **закрыта**

`scripts/install.sh:34-38`, `scripts/install.sh:106`, `README.md:16`  
Юнит ищется в `$HERE` и `$HERE/../deploy/systemd` **до** пакетов/БД/смены `current`; нет файла → exit 2. Локально из каталога репо поиск находит `deploy/systemd/mkmg-web.service`. README допускает и dist, и `scripts/` git-дерева. Запуск install на AlmaLinux из git-дерева Cursor не выполнял.

### 4. Сломанный markdown-забор в README — **закрыта**

`README.md:15-18`  
Блок закрыт обычным `` ``` ``. Чтение файла.

### 5. Статус этапа в README и handoff — **нет**

`README.md:5`, `docs/handoff/CURRENT.md:5`  
README по-прежнему «РЕАЛИЗОВАНО НО НЕ ПРИНЯТО»; CURRENT — «В РАБОТЕ → на проверке Cursor». В `9576a09` статус README не менялся. Для момента проверки вернее CURRENT.

### 6. PLAN.md 1a и firewalld — **закрыта**

`PLAN.md:356`  
Чеклист 1a: firewalld не трогается, веб только на 127.0.0.1, свои порты с 1b через `--add-port` без `--reload`. В `install.sh`/`uninstall.sh` по-прежнему нет `firewall-cmd`.

### 7. Адрес веба не loopback / `mkmg health` — **частично**

`src/gw/config.py:19`, `src/gw/config.py:39-41`, `src/gw/cli.py:69`, `tests/test_gwid_config.py:35-38`  
Закрыто: `config.load` отвергает хост вне `127.0.0.1` / `::1` / `localhost`; тест на три не-loopback; мутация проверки дала 3 failed. Хвост: CLI health по-прежнему строит URL из `cfg.web_host`, а не всегда из `127.0.0.1`. Для разрешённого `::1` URL `http://::1:8600/health` без скобок — см. находку р.2 №1. Штатный env и install пишут `127.0.0.1`.

### 8. `uninstall.sh --purge` при лежащем PostgreSQL — **закрыта**

`scripts/uninstall.sh:23-29`  
Выбран второй вариант предложения р.1: явное предупреждение, что БД и роль не сняты, и команды для ручного drop. Кластер не удаляется. `dropdb`/`dropuser` по-прежнему только при active postgresql; после предупреждения скрипт всё равно удаляет данные, конфиг и пользователя `mkmg`.

### 9. `recipients.status` без `server_default` в миграции — **закрыта**

`src/gw/migrations/versions/0001_initial.py:40`, `src/gw/db/models.py:47`, `tests/test_health_and_db.py:41-51`  
В 0001 и в модели есть `server_default="pending"`. Тест: SQL INSERT без `status` → `pending`. Мутация миграции уронила этот тест. Сверка `test_migration_head_matches_models` по-прежнему только имена колонок; default ловит новый тест. Тест на SQLite, стенд — PostgreSQL; для `server_default` в Alembic это тот же DDL-смысл.

### 10. Строки CLI вне каталога en/ru — **частично**

`src/gw/cli.py:43-50`, `src/gw/cli.py:78`, `src/gw/i18n.py:37-50`, `tests/test_i18n.py:11`  
Закрыто: `changed from default` и пометка invalid идут через `tr`, есть в RU, входят в `CODE_MSGIDS`, тест каталога их видит. Хвост: `web not reachable at …` по-прежнему литерал без `tr`. В `i18n.py:37` записано, что ошибки CLI остаются английскими; р.1 предлагал либо каталог, либо явно пометить весь CLI 1a как английский служебный вывод. Сделано среднее.

### 11. Пороги спама low/mid/high не связаны — **закрыта**

`src/gw/settings/service.py:12-14`, `src/gw/settings/service.py:54`, `src/gw/settings/service.py:68-75`, `tests/test_settings.py:78-87`  
`set` проверяет `low <= mid <= high` (`ORDERED_GROUPS`); равенство допускается; отказ без аудита. Мутация без `_check_order` уронила тест. Проверка только на `set`, не на уже лежащий в БД рассинхрон — для 1a достаточно.

### 12. Нет `scripts/verify.sh` — **частично**

`PLAN.md:128`, `docs/SKELETON.md:43`  
Закрыто по предложению р.1: в таблице стека и в SKELETON стендовый гейт отложен до 1b. Хвост: каркас репозитория в `PLAN.md:142` всё ещё пишет `scripts\ … verify.sh`, файла нет.

### 13. После отката install не проверял health — **закрыта**

`scripts/install.sh:112-125`  
После отката тот же `wait_health`; в лог `rollback OK` либо `rollback to $PREV did not come up either`. Код install всегда завершается 1 после провала health новой версии. Стенд (откат 0.1.99 → 0.1.0, health ok, rc=1) — только handoff.

### 14. ADR-0009 «принято» до приёмки — **закрыта**

`docs/adr/0009.md:3`, `docs/adr/README.md:13`  
Статус «предложено — к приёмке вместе с этапом 1a»; в реестре то же.

### 15. `is_default` / битое значение в CLI — **закрыта**

`src/gw/settings/service.py:35-45`, `src/gw/cli.py:42-43`, `tests/test_settings.py:90-97`  
`stored_invalid`; `settings list` печатает `!` и переведённую строку, значение — дефолт из `get`. Тест сервиса есть; CLI-вывод тестом не покрыт (чтение `cli.py`).

Сводка закрытия: **закрыта 12**, **частично 3** (7, 10, 12), **нет 1** (5).

## install.sh: PREV, откат, sha256, юнит

Разбор по коду после `bash -n` = 0. Стенд не открывался.

- **Юнит.** `$HERE/mkmg-web.service`, иначе `$HERE/../deploy/systemd/mkmg-web.service`. Dist кладёт юнит рядом (`tools/package.ps1:11`) — первый кандидат. Git-дерево: второй. Поиск до любых изменений системы.
- **sha256.** Нет `$REL/venv/bin/mkmg` или хеш не совпал → каталог релиза сносится и собирается заново, хеш пишется после pip. Совпавший хеш — пересборка пропускается (идемпотентность тех же бит).
- **PREV.** Только существующий симлинк, `readlink` без `-f`. Сравнение с `$REL` (абсолютный путь `/opt/mkmg/releases/<ver>`). После прошлого install цель абсолютная — совпадает с `$REL`.
- **Откат другой версии.** Health новой не поднялся, `PREV` непустой, `PREV != REL`, есть `$PREV/venv/bin/mkmg` → симлинк назад, restart, снова `wait_health`. Это как раз сценарий handoff: сломанная 0.1.99 при живой 0.1.0. Код этот путь поддерживает. Cursor на стенде не повторял.
- **Первая установка / health fail.** `PREV` пуст → stop службы, exit 1. Самоссылки `current → current` больше нет.
- **Та же версия, другой wheel.** Комментарий `install.sh:3-4`: отката нет, каталог тот же. После пересборки `PREV == REL`, ветка отката не берётся, служба останавливается. Старые биты уже удалены `rm -rf "$REL"` до health. Сценарий handoff со сломанной **0.1.99** эту дыру не закрывает: другая версия, 0.1.0 на диске остаётся.
- **Health в install** всегда `http://127.0.0.1:$PORT/health`, не `MKMG_WEB_HOST`. Со штатным env это верно.

## Новые находки раунда 2

### критично

Нет. Приёма SMTP нет; потери письма / 550 вместо 450 в этом коммите нет. Секретов и IP стенда в коде/тестах/install нет.

### важно

1. **Пересборка той же версии сносит живой релиз до проверки health**  
   `scripts/install.sh:87-92`, `scripts/install.sh:97-99`, `scripts/install.sh:122-128`  
   Суть: при другом sha256 той же версии `rm -rf "$REL"` удаляет каталог, на который уже смотрит `current` (и из которого может работать `mkmg-web`). Если pip или новый код не поднимают `/health`, откатываться некуда: `PREV == REL`, старых бит нет, служба останавливается. Комментарий это признаёт. Обновление «бамп версии» оставляет прошлый каталог; повтор той же 0.1.0 с битым wheel — нет. На 1a почты ещё нет, но `/health` и install-ready («после install шлюз рабочий») от этого зависят. Handoff проверял успешную пересборку той же версии и откат **другой** версии 0.1.99, не битый wheel той же 0.1.0.  
   Доказано: чтение `install.sh`; условие отката `PREV != REL`.  
   Предлагаю: собирать новый venv рядом (например `$REL.new` или `releases/<ver>-<sha12>`), переключать `current` после успеха, старый каталог не трогать до health; либо отвергать тот же номер версии при другом wheel и требовать бамп.

### мелочь

1. **`::1` разрешён, URL health без скобок; install проверяет только 127.0.0.1**  
   `src/gw/config.py:19`, `src/gw/cli.py:69`, `scripts/install.sh:114`  
   Суть: `LOOPBACK_HOSTS` включает `::1`. `mkmg health` строит `http://::1:<port>/health`. Локально `urlparse(...).port` даёт `ValueError: Port could not be cast to integer value as ':1:8600'`. Если env руками поставить `::1`, uvicorn слушает только IPv6 loopback, а install/`wait_health` стучится в `127.0.0.1` — health может не сойтись при живой службе. Штатный env — `127.0.0.1`. Тест принимает/отвергает `::1` не проверяет.  
   Предлагаю: для URL брать хост в скобках, если это IPv6; либо на 1a оставить только `127.0.0.1` и `localhost`; install health — на тот же loopback, что в env, с корректным URL.

2. **Статус README / CURRENT не сведён** — хвост находки р.1 №5, `README.md:5`, `docs/handoff/CURRENT.md:5`.

3. **`web not reachable at` вне каталога** — хвост находки р.1 №10, `src/gw/cli.py:78`.

4. **В дереве PLAN.md всё ещё `verify.sh`** — хвост находки р.1 №12, `PLAN.md:142`. Файла нет; §4 уже говорит «с 1b».

5. **`uninstall.sh --purge` при лежащем PostgreSQL удаляет пользователя `mkmg`, роль остаётся**  
   `scripts/uninstall.sh:27-31`  
   Суть: предупреждение есть (находка р.1 №8 закрыта текстом). Дальше всё равно `userdel mkmg`. Роль без одноимённого системного пользователя остаётся до ручного drop.  
   Предлагаю: не удалять пользователя, пока роль не снята; либо остановиться после предупреждения, не делая вид, что purge завершён.

## Итог проверки этапа 1a, раунд 2

Исправления закрыли все три «важно» р.1 (PREV на первой установке, пересборка по sha256, поиск юнита) и большую часть мелочей. Гейт зелёный: ruff чисто, **36** тестов. Три запрошенные мутации тесты ловят. По PLAN.md §1.1 п. 5 этап ещё не «без критично и важно»: открыто новое **важно** по пересборке той же версии.

Закрытие р.1: закрыта **12**, частично **3**, нет **1**.

Открыто сейчас: **критично 0**, **важно 1**, **мелочь 5** (из них 3 — хвосты частично/не закрытых пунктов р.1).

Мутации: (а) `_check_order` — **1 failed / 35 passed**; (б) loopback — **3 failed / 33 passed**; (в) `server_default` — **1 failed / 35 passed**. Все три поломки тесты поймали. После отката дерево чистое, повторный verify — **36 passed**.

✅ Проверено автоматически: `git show --stat 9576a09` (21 файл, 360+/36−); сверка находок 1–15 с кодом и docs; `tools/verify.ps1` (ruff OK, pytest 36 passed); мутации (а)(б)(в) с сырыми числами и откатом; `bash -n` install/uninstall (0/0); `git check-attr` LF; разбор PREV/sha256/юнита/отката; локальные `config.load` / `urlparse` для `::1`; graphify query/explain/path и `update .`; поиск секретов/IP/firewalld/`alert|confirm|prompt`.

👀 Требует ручной проверки: стенд в этой проверке не открывался (откат 0.1.99, пересборка sha256, health, соседи — только handoff Claude); битый wheel **той же** версии 0.1.0 (находка р.2 важно №1) на AlmaLinux; запуск `scripts/install.sh` из git-дерева; `mkmg health` при `MKMG_WEB_HOST=::1`; симлинки `current` глазами на AlmaLinux (локальный Git Bash симлинк не создал).
