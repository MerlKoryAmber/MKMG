# REVIEW: действия правил, раунд 2

Исполнитель: Cursor (проверяющий, CLAUDE.md §26). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-rule-actions-round2.md`.
Предмет: исправления находок `docs/agent_reports/rule-actions/REVIEW.md`. Коммит фикса `4c09e90` после `fd8cd36` на `feature/rule-actions`. `HEAD` = `3e79cdb` (ТЗ раунда 2).
Время: 20.12.2026, 18:10 МСК.
Код не правился. Мутация — правка на месте и `git checkout --` сразу после прогона. Коммит не делался. Писем на лабе не слали. Синтетика `cursor-ra2` создана в консоли и удалена в том же шаге.

Дерево на старте: чистое, кроме `docs/agent_reports/user-testing/shots/`. После мутации снова чистое, кроме этого каталога и настоящего отчёта.

## Команды и сырые числа

- pytest: `C:\Code\MKMG\.venv`, `PYTHONPATH=src`: **326 passed, 3 skipped**, 95.18 с. К раунду 1 (**323** / **3**) добавлены **3** проверки: два параметра `Content-ID` / `content-language` и `test_redirect_retry_after_partial_delivery_sends_nothing_twice`. `tests/test_rule_actions.py`: **28** собрано (раунд 1: **25**). Пропуски: POSIX.
- ruff (`src tests`): All checks passed.
- Мутация ретрая: `dispatch.pending` = все получатели, без пропуска `DONE` → `test_redirect_retry_after_partial_delivery_sends_nothing_twice` **1 failed**. На повторе redirect ушёл снова: `sent[1] == ['claude-review@example.local']`, ждали `['v@example.local']`. После отката тот же тест **1 passed**.
- Локально (`check_actions` / `store.import_rules`, sqlite в памяти, без записи в репозиторий):
  - отказ: `From`, `Content-ID`, `Content-Language`, `content-type`, `CONTENT-DISPOSITION`, `Content-Transfer-Encoding` — **6 / 6** и формой движка, и импортом YAML;
  - приняты: `X-Mailer`, `Content` (без дефиса) — **2 / 2**.
- Локально TestClient, язык `ru`: отказ нового правила `From` — **400**, поля `From` / `[keep]` / `cursor-keep` / `drop` на месте; отказ правки `Content-ID` — **400**, в форме `Content-ID` / `[NEW]` / `newtag` / `bounce`, сохранённого `X-Mailer` нет. Текст: `удалить заголовок: From, To, Cc, Date, Message-ID, MIME, Content-* и X-MKMG-* удалять нельзя`. Имени правила и `header_remove:` в тексте отказа нет. `str(RuleError)` по-прежнему `cursor-local: header_remove: …` (журнал/CLI).
- Лаба, консоль, вход без пароля. На узле выложен фикс: `engine.py:163` `startswith(("x-mkmg-", "content-"))`, `pages_filter.py:356` `_Typed`, `tracking_detail.html:36` `detail` у `redirect`, `admin.html:24` `service_label`. Релиз `0.8.0-912b810b0989`, выкладка 17:54 МСК. Консоль, веб, Postfix — `active`. `/health` **ok**, версия **0.8.0**. Браузерных `alert`/`confirm`/`prompt` в HTML: **0**. Язык до прогона English, после уборки English. Правил `cursor-` до и после: **0**. Очередь пустая.
- Гейт `scripts/verify.sh` Cursor не гонял (ТЗ: писем на лабе не слать).
- `tools\graphify.ps1 update .` → **2286** узлов, **5179** рёбер.

Консоль лабы снималась HTTPS-клиентом: хранилище сертификатов Python не видит корень лабы, поэтому проверка TLS для этого зонда была выключена. Разметка и коды ответа — те же, что отдаёт консоль.

---

## Закрытие находок раунда 1

| р1 | Суть | Статус | Доказательство |
| --- | --- | --- | --- |
| важно 1 | отказ сохранения стирает введённые действия | **закрыта** | `pages_filter.py:196-206,356`: форма собирается из POST (`_Typed`), не из сохранённого правила. Лаба, правило `cursor-ra2`. Новое: `From` и отдельно `Content-ID` → **400**, в форме `From`/`Content-ID`, `[cursor-ra2]`, `cursor-ra2`, финал `drop`; в списке правила нет. Существующее (id 63, сохранено выключенным: `X-Mailer` / `[cursor-ra2]` / `cursor-ra2` / `drop`): отказ `From` → в форме `From` / `[cursor-new]` / `cursor-new` / `bounce` / суффикс; к `X-Mailer` не откатилось. Повторное открытие: в БД по-прежнему `X-Mailer` / `[cursor-ra2]` / `drop`. Отказ `Content-ID` на существующем: `Content-ID` / `[cid]` / `cursor-cid` / `drop` / приоритет `41`. После проверки правило удалено. |
| важно 2 | русский отказ — технический английский и имя правила | **закрыта** | `engine.py:203` кладёт внутренний текст в `ui`; `labels.py:191-197` переводит `ui`. Лаба, язык ru, четыре отказа (новое/существующее × `From`/`Content-ID`): `удалить заголовок: From, To, Cc, Date, Message-ID, MIME, Content-* и X-MKMG-* удалять нельзя`. Имени `cursor-ra2` в начале нет. `header_remove:` в тексте нет. Каталог `messages.po:2606-2607`. |
| важно 3 | `Content-*` защищены не все | **закрыта** | `engine.py:163`: любое имя с префиксом `content-`. Лаба: форма отвергла `Content-ID` (новое и существующее). Локально импорт YAML отверг `Content-ID` и `Content-Language`. Тест `tests/test_rule_actions.py:49-50`. |
| важно 4 | в карточке нет адреса redirect | **закрыта** | `tracking_detail.html:36`: для `redirect` выводится `получатель → detail`. Тест `tests/test_rule_actions.py:259`: на `/tracking/<gw_id>` есть `u@example.local → claude-review@example.local`. Живое письмо на лабе не создавали (почту не слали). |
| мелочь 5 | описание «Remove header» короткое | **закрыта** | `pages_objects.py:77`, каталог `messages.po:2609-2610`. Лаба `/objects/action`: «кроме From, To, Cc, Date, Message-ID, MIME, Content-*». Старой фразы «кроме From, To, Date» нет. |
| мелочь 6 | Administration → Services показывает `active` | **закрыта** | `admin.html:24` берёт `service_label`. Лаба, язык ru, вкладка Services: **11** плашек, все `работает`; сырого `active` на странице **0**. |
| мелочь 7 | SKELETON называл ADR до 0016 | **закрыта** | `docs/SKELETON.md:123`: `0001…0017` (коммит `9b96086`). |
| мелочь 8 | гейт drop не проверял отсутствие отчёта | **закрыта** | `scripts/verify.sh:490-492`: успех только если темы `RA-drop` нет в sink **и** статус `blocked`. Тема отчёта совпадает с темой письма — пустой sink ловит и отчёт. Гейт заново не гонялся. |
| мелочь 9 | вступление списка правил без bounce/drop | **закрыта** | `rules.html:4`, каталог `messages.po:2613-2618`. Лаба, ru: «принять, заблокировать, вернуть, удалить, карантин». |
| мелочь 10 | нет автотеста ретрая redirect | **закрыта** | `tests/test_rule_actions.py:233-259`. Мутация `pending = все получатели` → тест красный (повторная отправка redirect). После отката зелёный. |

Все **4** важные и **6** мелочей раунда 1 закрыты.

---

## Находки

Критических и важных нет. На разобранном отказе сохранения письмо не участвует: правило в БД не пишется, очередь на лабе пустая.

### мелочь

1. **CHANGELOG всё ещё пишет 323 теста** — `CHANGELOG.md:15`. После `4c09e90` pytest **326** / **3**, в `test_rule_actions.py` **28** проверок. Предложение: поправить число в том же docs-коммите, что и приёмка раунда.

Других новых находок по предмету раунда нет.

---

## Сценарии лабы (раунд 2)

| № | Сценарий | Ожидание | Факт | |
| --- | --- | --- | --- | --- |
| 1 | Новое `cursor-ra2`: отказ `From` и `Content-ID` с меткой темы, меткой и финалом | 400, поля на месте, правило не создано | Оба отказа **400**; поля `From`/`Content-ID`, `[cursor-ra2]`, `cursor-ra2`, `drop`; в списке нет | ✅ |
| 2 | Существующее `cursor-ra2`: отказ `From` и `Content-ID` | 400, введённое на месте, БД без изменений | Отказ `From`: форма `From`/`[cursor-new]`/`bounce`; открытие снова — сохранённые `X-Mailer`/`[cursor-ra2]`/`drop`. Отказ `Content-ID`: форма `Content-ID`/`[cid]`/`41` | ✅ |
| 3 | Текст отказа на ru | Без технического английского и без имени правила в начале | Четыре отказа, один текст каталога (см. закрытие 2) | ✅ |
| 4 | Administration → Services | Состояние словами | **11** × `работает`, `active` нет | ✅ |
| 5 | Уборка `cursor-ra2` | Правила `cursor-` нет | Удалено, в списке **0**, язык English | ✅ |

Сводка: закрыто **10 / 10** находок раунда 1; сценарии лабы **5 ✅ / 0 ❌**; новые находки: критично **0**, важно **0**, мелочь **1**. pytest **326** passed / **0** failed / **3** skipped. ruff чисто.

✅ Проверено автоматически: pytest 326/3; ruff; мутация ретрая (тест красный); локальные пробы формы, YAML `Content-*` и текста отказа; консоль лабы (отказ нового и существующего правила, службы, уборка `cursor-`); остаток `cursor-` = 0.

👀 Требует ручной проверки: карточка живого письма с redirect на лабе (почту не слали; локальный тест видит «кто → куда»); гейт drop без отчёта — смотреть при следующем прогоне `verify.sh`.
