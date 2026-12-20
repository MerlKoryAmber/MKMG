# REVIEW: лаба — вход в консоль без пароля

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-lab-passwordless.md`.
Предмет: ветка `feature/lab-passwordless`, коммит `a1cd2cb` (diff от `main`). `HEAD` = `a1cd2cb`. `main` = `0d1ae6c`.
Время: 20.12.2026, 13:40 МСК.
Код не правился. Мутация — правка на месте, затем `git checkout -- src/gw/web/pages_session.py`. Коммит не делался, стенд не трогался. Создан только этот файл.

Дерево на старте чистое. После мутации `git status` снова чистый (кроме этого отчёта).

## Команды и сырые числа

- `git diff main...HEAD --shortstat`: **18** файлов, **177** insertions, **7** deletions.
- pytest: `C:\Code\MKMG\.venv`, `PYTHONPATH=src`: **289 passed, 3 skipped**, 1 warning (`StarletteDeprecationWarning`), 68.79 с. Совпало с CHANGELOG (289). Пропуски: POSIX.
- ruff (`src tests`): All checks passed.
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh`: код выхода **0**.
- Мутация: в `pages_session.login_dev` сняты строки проверки `dev_passwordless` и `HTTPException(404)` → полный pytest **1 failed, 288 passed, 3 skipped**. Упал `test_off_by_default_no_buttons_and_no_endpoint`: `POST /login/dev` дал **303**, не 404. После отката тот же файл: **3 passed**.
- Локально (TestClient, не стенд), без записи в репозиторий:
  - выкл.: `GET /login` без кнопок и без `dev-banner`; `POST /login/dev` → **404**, cookie нет; заголовки `X-MKMG-DEV-PASSWORDLESS: on` → **404**; `POST /Login/dev` → **404**; `POST /login/dev/` → **307** на `/login/dev`; `GET`/`PUT`/`HEAD /login/dev` → **405**; приложение без `console=True` (`mkmg-web`) `POST /login/dev` → **404**.
  - вкл.: русская страница входа — плашка и «Войти как»; `claude-audit` (выкл.) на странице нет; `claude-admin` / `qmanager` / `helpdesk` есть. `POST` как `claude-qmanager` → 303 `/dashboard`, сессия `kind=console role=qmanager`, `/rules` и `/config/users` → **403**, аудит `login.dev` **1** запись. Журнал аудита по-русски: «Вход без пароля (режим разработки)», сырого `login.dev` на странице нет. Имя `  Claude-Admin  ` → 303. Выключенная учётка → 303 `/login` без cookie.
  - неверный пароль при включённом режиме: **401**, плашка есть, кнопок `/login/dev` нет.
  - после 6 неверных паролей `locked_until` задан, вход паролем **401**, `POST /login/dev` → **303** и cookie; `locked_until` после этого остаётся.
  - портал при вкл.: `GET /portal/login` — `dev-banner` **есть**, формы `/login/dev` нет; пустой и неверный пароль → **401**; верный AD-bind → 303 `/portal`; `GET /portal` **200** с плашкой; `/dashboard` → 303. `POST /portal/login` с ошибкой **401** тоже с плашкой.
  - `config.load`: `{}` / `off` / `yes` / `true` / `1` → False; `on` / `ON` / ` on ` → True. В реестре настроек ключа passwordless нет.
- Симуляция фрагмента `install.sh` под `set -euo pipefail`: `grep` без строки `MKMG_DEV_PASSWORDLESS=on` не валит скрипт; `sed` снимает строку.
- Стенд Cursor не открывал. «Лаба: включено; гейт 119/119» — из CHANGELOG, без SSH.
- `tools\graphify.ps1 update .` → **2099** узлов, **4798** рёбер.

Сверка с ТЗ:

1. Флаг только из `install.sh` (root) → `MKMG_DEV_PASSWORDLESS` в `/etc/mkmg/mkmg.env` (создаётся root:mkmg 640). Без ключа при обновлении файл не трогается. Консоль (`ProtectSystem=strict`) и `mkmg settings` флаг не пишут. По умолчанию выкл. Юнит `mkmg-console` читает `EnvironmentFile`, `install.sh` перезапускает службу.
2. Выкл. — см. числа выше. Вкл. — кнопки включённых учёток, обычная сессия с ролью, аудит `login.dev`, плашка на входе и на страницах консоли.
3. Вход портала по-прежнему с паролем AD; кнопки «Войти как» на портале нет. Плашка режима на портале есть (важно 1).
4. Заголовки и иной регистр пути вход без флага не открывают. `GET` даёт 405, не 404 (мелочь 2). Процесс `mkmg` читает `/etc/mkmg` (группа, 640), писать файл и перезапускать юнит без root по установке нельзя (`nologin`, `ProtectSystem=strict`).
5. Четыре новые строки есть в `messages.po`; `test_i18n` зелёный; в шаблонах строки через `_()`. Подпись аудита `login.dev` в `labels.audit_action`.
6. README, CHANGELOG, SKELETON (строка install), handoff обновлены. В таблице эндпоинтов SKELETON `/login/dev` нет (мелочь 4). CHANGELOG пишет, что портал не затронут — плашка на портале есть (важно 1).

---

## Находки

### критично

Нет. Путь письма эта ветка не меняет. Выключенный режим не выдаёт сессию на `POST /login/dev`.

### важно

1. **Плашка режима разработки показывается на портале владельца ящика**  
   `src/gw/web/core.py:116`, `src/gw/web/templates/login.html:11`, `src/gw/web/templates/base.html:37`, `src/gw/web/pages_session.py:198-214`  
   Суть: ТЗ п. 3 — `/portal/login` режимом не затронут. CHANGELOG: «Портал владельца ящика не затронут». `render()` кладёт `dev_passwordless` во все шаблоны. Портал использует те же `login.html` и `base.html`, что консоль. При включённом флаге владелец ящика видит красную плашку «вход без пароля» на входе, на ошибке 401 и на страницах карантина. Кнопок «Войти как» на портале нет: `portal_login_page` не передаёт `dev_users`. Пароль AD по-прежнему нужен: пустой и неверный → 401, верный bind → 303 `/portal`.  
   Доказано: TestClient с `dev_passwordless=True`: `GET /portal/login` содержит `dev-banner` и не содержит `/login/dev`; после входа `GET /portal` — плашка есть; `POST /portal/login` без пароля → 401. Тесты `tests/test_dev_login.py` портал не открывают.  
   Предлагаю: плашку и флаг шаблона включать только для консоли (`/login` и сессия `kind=console`), портал оставить как был. Тест: при включённом режиме `GET /portal/login` и страница портала без `dev-banner`.

### мелочь

1. **После неверного пароля пропадают кнопки «Войти как»**  
   `src/gw/web/pages_session.py:107-119`  
   Повторный `render` страницы входа не передаёт `dev_users`. Плашка остаётся (`render` ставит `dev_passwordless`). Кнопки возвращаются после перезагрузки `GET /login`. На лабе после опечатки в пароле вход без пароля с этой же страницы пропадает.  
   Доказано: `POST /login` с неверным паролем при включённом режиме → 401, в HTML есть `dev-banner`, нет `/login/dev` и «Sign in as».  
   Предлагаю: в ветке ошибки тоже передать `dev_users=_dev_users(request)`.

2. **`GET /login/dev` отвечает 405, ТЗ ждёт 404**  
   `src/gw/web/pages_session.py:137-141`  
   Маршрут объявлен только как POST. Пока флаг выключен, POST даёт 404 (проверка внутри обработчика), GET/PUT/HEAD — 405 Method Not Allowed, сессии нет. Обхода входа нет. Формулировка ТЗ «`/login/dev` → 404» для GET не выполняется.  
   Доказано: TestClient, режим выкл.: GET 405, POST 404.  
   Предлагаю: при выключенном флаге на любой метод отвечать 404 (отдельный обработчик или проверка до различия методов). Тест на GET.

3. **`install.sh --help` не показывает `--dev-passwordless`**  
   `scripts/install.sh:6,33`  
   `--help` печатает `sed -n '2,13p'`. Ключ описан в строках 18–19. Строка использования в комментарии по-прежнему только `[--test-sink]`.  
   Доказано: чтение файла.  
   Предлагаю: расширить диапазон help и строку usage.

4. **В `docs/SKELETON.md` нет эндпоинта `/login/dev`**  
   `docs/SKELETON.md:95`  
   В строке install ключ добавлен. Таблица эндпоинтов по-прежнему «консоль (`/login`, `/dashboard`, …)». Чеклист скелета: новый эндпоинт → строка здесь.  
   Предлагаю: указать `POST /login/dev` (лаба, 404 если флаг выкл.).

5. **В `tools/deploy-stand.ps1` появился UTF-8 BOM**  
   `tools/deploy-stand.ps1:1`  
   В `main` файл начинается с `#` (`23 20`). В ветке — `EF BB BF`. Скрипт по-прежнему с комментариями и `param`. На смысл выкладки не влияет.  
   Доказано: `Format-Hex` рабочей копии и `git show main:tools/deploy-stand.ps1`.  
   Предлагаю: сохранить файл без BOM, как в `main`.

6. **Тесты не закрывают портал, роль сессии и GET**  
   `tests/test_dev_login.py:17-48`  
   Три теста: разбор флага, выкл. (кнопки + POST 404), вкл. (кнопки, выключенная учётка, вход admin, плашка на dashboard, аудит, отказ неизвестному и выключенному). Мутация проверки флага ловится одним тестом (303 вместо 404). Не проверяются: портал без плашки, сессия с ролью не-admin, плашка после входа не-admin, GET, повторный рендер после неверного пароля. Роль qmanager и 403 на `/rules` Cursor проверил отдельно — в наборе этого нет.  
   Предлагаю: тесты на пункты ТЗ 2–3, не только на admin.

7. **В журнале аудита актор входа без пароля — `login:имя`**  
   `src/gw/web/auth.py:272`, `src/gw/web/labels.py:111-121`  
   `labels.actor` снимает префиксы `web:` / `portal:` / `cli:`. Строка `login:claude-admin` показывается как есть. Тот же префикс уже стоит у `user.locked`. Подпись действия при этом человеческая.  
   Доказано: после `POST /login/dev` страница `/audit` содержит `login:claude-admin` и английскую подпись «Sign-in without a password (development mode)».  
   Предлагаю: показывать `login:NAME` так же, как `cli:` (подпись «вход»), либо писать актор иначе.

---

## Что предлагаю не считать дефектом этой проверки

- Вход без пароля обходит блокировку после неверных паролей: так устроен режим лабы (пароль не спрашивается). Имеет смысл явно записать в README.
- CSRF на `/login/dev` нет — как на обычном `POST /login`. Образец MK FW шлёт antiforgery; у консоли MK MG форма входа без токена с этапа 5.
- `auth.login_dev` сам флаг не читает: его проверяет HTTP-обработчик. Других вызовов в дереве нет.
- `load_for_cli` берёт `MKMG_DEV_PASSWORDLESS` из окружения процесса. Юнит задаёт окружение из файла root. Отдельной команды CLI включить флаг нет.

---

✅ Проверено автоматически: diff vs `main`, чтение кода и образца MK FW, ruff, pytest **289 passed / 3 skipped**, `bash -n install.sh` **0**, мутация проверки флага → **1 FAIL**, зонды TestClient (выкл./вкл., роли, портал, заголовки, методы, блокировка), i18n-тест в общем прогоне, `graphify update` **2099 / 4798**.

👀 Требует ручной проверки: стенд Cursor не открывал — включение на лабе, гейт 119/119, вид кнопок и плашки в браузере, соседи после выкладки. Приёмка — владелец, в консоли `https://<стенд>:8006/`.

---

## Раунд 2

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-lab-passwordless-round2.md`.
Предмет: последний коммит на `feature/lab-passwordless` после `a1cd2cb` — `86a3d84`. `HEAD` = `86a3d84`. `main` = `0d1ae6c`.
Время: 20.12.2026, 13:50 МСК.
Код не правился. Мутации — правка на месте, затем `git checkout -- src/gw/web/core.py`. Коммит не делался, стенд не трогался. Раунд 1 выше не менялся. Дописан только этот раздел.

Дерево на старте чистое. После мутаций `git status` снова чистый (кроме этого отчёта).

### Команды и сырые числа

- `git diff main...HEAD --shortstat`: **20** файлов, **338** insertions, **9** deletions. Коммит `86a3d84`: **11** файлов, **166** / **7**.
- pytest: `C:\Code\MKMG\.venv`, `PYTHONPATH=src`: **290 passed, 3 skipped**, 1 warning (`StarletteDeprecationWarning`), 76.55 с. В раунде 1 было 289; добавлен один тест. Пропуски: POSIX.
- ruff (`src tests`): All checks passed.
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh`: код выхода **0**. `--help`: код **0**, в тексте есть `[--dev-passwordless on|off]` и описание ключа (строки 6 и 18–19).
- `tools/deploy-stand.ps1`: первые байты `23 20` (`# `), BOM нет. То же начало, что у `main`.
- Мутация 1 (ТЗ): в `core.render` условие портала снято, осталось `bool(w.extra.get("dev_passwordless"))` → полный pytest **1 failed, 289 passed, 3 skipped**. Упал `test_portal_untouched_role_kept_buttons_after_typo`: на `GET /portal/login` снова есть `dev-banner`. После отката тот же файл: **4 passed**.
- Мутация 2 (дополнительно): снята только проверка `p.kind == "console"`, путь `/portal*` оставлен → `tests/test_dev_login.py` **4 passed**. Страницы портала после входа набор не открывает; их закрывает `path.startswith("/portal")`.
- Локально (TestClient, не стенд), без записи в репозиторий, флаг вкл.:
  - `GET /login`: плашка и кнопки. Неверный пароль → **401**, плашка есть, `/login/dev` и «Sign in as» на месте.
  - `POST /login/dev` как `claude-qmanager` → 303 `/dashboard`, сессия `kind=console role=qmanager`, `/rules` и `/config/users` и `/audit` → **403**, на `/dashboard` плашка есть. `claude-helpdesk` → 303 `/dashboard` с плашкой.
  - `GET /portal/login`: **200**, `dev-banner` нет, `/login/dev` нет. `POST /portal/login` с пустым и неверным паролем → **401**, плашки нет. Верный bind → 303 `/portal`. `GET /portal`, `/portal/q/spam`, `/portal/q/attachment`, `/portal/lists/welcome`, `/portal/lists/block` — **200**, плашки нет. Портальная сессия на `/dashboard` → **303**.
  - После `POST /login/dev` как `claude-admin`: `/audit` en — `claude-admin (sign-in)`, сырого `login:claude-admin` нет, действие «Sign-in without a password (development mode)». ru — `claude-admin (вход)`, «Вход без пароля (режим разработки)». После блокировки `claude-helpdesk` актор на `/audit` — `claude-helpdesk (sign-in)`, сырого `login:` нет.
  - После 6 неверных паролей вход паролем **401**, `POST /login/dev` → **303** `/dashboard` и cookie.
- Флаг выкл.: `GET`/`HEAD`/`POST`/`PUT`/`PATCH`/`DELETE /login/dev` → **404**, cookie нет. `OPTIONS` и `TRACE` → **405**, заголовок `Allow: DELETE, GET, POST, HEAD, PUT, PATCH`. `GET /Login/dev` и `/login/DEV` → **404**. `POST /login/dev/` → **307** на `/login/dev`.
- Флаг вкл., не POST: `GET`/`HEAD`/`PUT`/`PATCH`/`DELETE /login/dev` → **303** `/login`, cookie нет. `OPTIONS`/`TRACE` → **405**.
- `mkmg-web` без `console=True`: `POST /login/dev` → **404**.
- Стенд Cursor не открывал.
- `tools\graphify.ps1 update .` → **2113** узлов, **4814** рёбер.

### Закрытие находок раунда 1

| р1 | Суть | Статус | Доказательство |
| --- | --- | --- | --- |
| важно 1 | плашка режима на портале владельца ящика | **закрыто** | `core.py:116-118`: флаг шаблона только если путь не `/portal*` и сессии нет или `kind=console`. Зонд: `/portal/login`, 401 и пять страниц портала без `dev-banner`. Мутация условия → 1 FAIL на `GET /portal/login`. |
| мелочь 1 | после неверного пароля пропадают кнопки «Войти как» | **закрыто** | `pages_session.py:117`: в ветке 401 снова `dev_users=_dev_users(request)`. Зонд: 401, `/login/dev` и «Sign in as» есть. Тест `tests/test_dev_login.py:59-60`. |
| мелочь 2 | `GET /login/dev` отвечал 405 | **закрыто** | `pages_session.py:138-144`: выкл. → 404 на GET/HEAD/POST/PUT/PATCH/DELETE; вкл. и не POST → 303 `/login`. Тест: GET выкл. → 404 (`:27`), GET вкл. → `/login` (`:61`). Хвост OPTIONS/TRACE — мелочь 1 этого раунда. |
| мелочь 3 | `install.sh --help` без `--dev-passwordless` | **закрыто** | `install.sh:6,33`: usage с ключом, `sed -n '2,19p'`. Прогон `--help` печатает оба фрагмента. |
| мелочь 4 | в SKELETON не было `/login/dev` | **закрыто** | `docs/SKELETON.md:95`: `POST /login/dev`, лаба, выкл. → 404. |
| мелочь 5 | UTF-8 BOM в `tools/deploy-stand.ps1` | **закрыто** | Файл начинается с `23 20`, как `main`. |
| мелочь 6 | тесты не закрывали портал, роль и GET | **частично** | Добавлен `test_portal_untouched_role_kept_buttons_after_typo`: портал login без плашки, кнопки после опечатки, GET, qmanager и 403 на `/config/users`. Нет: 401 портала, страницы карантина после входа, актор на `/audit`, PUT. Мутация проверки `kind` набор не роняет. |
| мелочь 7 | актор `login:имя` в журнале аудита | **закрыто** | `labels.py:121-122`, `messages.po:2258-2259`. Зонд `/audit`: `claude-admin (sign-in)` / `(вход)`; то же для `user.locked`. Тест страницу аудита не открывает (qmanager получает 403). |
| README | оговорка про блокировку и портал | **закрыто** | `README.md:19-20`: блокировка кнопок не касается, портал режимом не затронут. |

### Находки

#### критично

Нет. Путь письма эта правка не меняет. Выключенный режим не выдаёт сессию. Портал по-прежнему требует пароль AD.

#### важно

Нет. Плашка и флаг шаблона на портале сняты; консоль при включённом флаге плашку показывает.

#### мелочь

1. **`OPTIONS` и `TRACE /login/dev` по-прежнему 405**  
   `src/gw/web/pages_session.py:138`  
   Суть: ТЗ р2 — выкл. → 404 на любой метод; вкл. и не POST → `/login`. В маршрут внесены GET/HEAD/POST/PUT/PATCH/DELETE. Starlette на неперечисленный метод отвечает 405 до обработчика, проверка флага не вызывается. Обхода входа нет, cookie нет.  
   Доказано: TestClient, флаг выкл. и вкл.: `OPTIONS` и `TRACE` → **405**, `Allow: DELETE, GET, POST, HEAD, PUT, PATCH`. GET при выкл. уже **404**.  
   Предлагаю: при выключенном флаге любой метод, включая OPTIONS, отвечает 404 (перехват до маршрутизации или полный список методов). Тест на OPTIONS.

2. **Новый тест не открывает страницы портала после входа, 401 и журнал аудита**  
   `tests/test_dev_login.py:52-67`  
   Суть: р1 предлагал проверить и `GET /portal/login`, и страницу портала без `dev-banner`. Сейчас проверяется только страница входа портала. Роль qmanager проверяется 403 на `/config/users`; `/rules` в этом тесте нет (зонд: тоже 403). Актор `login:` тест не видит: у qmanager `/audit` → 403, вход admin в первом тесте смотрит только строку БД. Мутация «снять `p.kind == "console"`» даёт **4 passed**.  
   Доказано: чтение теста; мутация 2; зонды 401 портала, пяти страниц портала и `/audit` выше — поведение кода верное, набор его не держит.  
   Предлагаю: в том же тесте после входа на портал открыть `/portal` (нужен `ad_bind`); отдельно admin после `POST /login/dev` читает `/audit` и видит подпись актора без префикса `login:`.

3. **CHANGELOG не догнал правку р1: плашка «на всех страницах» и 289 тестов**  
   `CHANGELOG.md:6-9`  
   Суть: после `86a3d84` портал плашку не показывает, pytest здесь **290**. CHANGELOG в этом коммите не менялся: «на всех страницах — красная плашка», «тесты 289». README оговорку про портал получил.  
   Доказано: чтение CHANGELOG; pytest 290.  
   Предлагаю: плашка на страницах консоли, портал без плашки; число тестов 290.

### Что предлагаю не считать дефектом этой проверки

- `POST /login/dev/` по-прежнему **307** на `/login/dev`, затем 404 или вход — как в раунде 1.
- Вход без пароля обходит блокировку: README это теперь пишет.
- Проверка `p.kind == "console"` при живых маршрутах `/portal*` почти запасная: все страницы портала начинаются с `/portal`. Имеет смысл оставить.
- CSRF на `/login/dev` нет — как на обычном `POST /login` с этапа 5.

---

✅ Проверено автоматически: diff `86a3d84` и ветки vs `main`, чтение кода, ruff, pytest **290 passed / 3 skipped**, `bash -n install.sh` **0**, `--help` с ключом, BOM снят, мутация условия портала → **1 FAIL**, зонды TestClient (портал login/401/карантин, кнопки после опечатки, методы, qmanager, аудит, блокировка), `graphify update` **2113 / 4814**.

👀 Требует ручной проверки: стенд Cursor не открывал — вид консоли и портала в браузере на лабе, гейт, соседи после выкладки. Приёмка — владелец.
