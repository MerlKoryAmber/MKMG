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
