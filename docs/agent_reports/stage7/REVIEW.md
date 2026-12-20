# REVIEW: этап 7 (метки и модель в тени), раунд 1

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage7.md`.
Предмет: ветка `feature/stage7-model`, коммиты `95acd76` и `ed9b4a0` (diff от `feature/stage6-outbound`). `HEAD` = `ed9b4a0`. ADR-0015 в `main` (`0e4e7be`). Версия 0.7.0.
Время: 20.12.2026, 06:45 МСК.
Код не правился. Мутации — правка на месте, затем `git checkout -- <файл>`. Коммит не делался, стенд не трогался. Создан только этот файл.

Дерево на старте чистое. После мутаций `git status` снова чистый (кроме этого отчёта).

## Команды и сырые числа

- `git diff feature/stage6-outbound...HEAD --shortstat`: **27** файлов, **760** insertions, **13** deletions.
- `tools\verify.ps1` в этом worktree не запускался: нет `C:\Code\MKMG-s7\.venv`, скрипт создал бы его. Тот же гейт (ruff + pytest) на `C:\Code\MKMG\.venv` и `PYTHONPATH=src`: ruff «All checks passed»; pytest **265 passed, 1 skipped** (`tests/test_console_ops.py:220`, POSIX only), 1 warning (`StarletteDeprecationWarning`), 78.04 с. Совпало с REPORT (265).
- Мутации (каждая — правка → полный pytest → откат файла):
  1. `dispatch._verdicts`: правила видят `model` (снят фильтр `source != "model"`) → **1 failed, 264 passed, 1 skipped**. Упал `test_rules_never_see_the_model`.
  2. `shadow.verdict`: снят `try/except` → **1 failed, 264 passed, 1 skipped**. Упал `test_shadow_off_by_default_and_errors_never_raise` (`FileNotFoundError` на `/nonexistent/model.json`).
  3. `labels.collect`: снято `actor != "system"` → **1 failed, 264 passed, 1 skipped**. Упал `test_labels_from_human_actions_only_and_idempotent` (`added` **3 != 2**).
  4. `labels.collect`: к `spam;%` добавлен `virus;%` → **1 failed, 264 passed, 1 skipped**. Упал тот же тест (`added` **3 != 2**).
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → **0**; `uninstall.sh` → **0**; `verify.sh` → **0**.
- Локально (не стенд), без записи в репозиторий:
  - Тень, стартовые правила. SA 0.1, модель всегда `spam` (`bias` 20): доставок **1** и при `shadow` off, и при on; заголовок `X-MKMG-Model: spam 1.000 shadow`. SA 9.5, модель всегда `ham` (`bias` −20): доставок **0** (блок стартера). Решение не сдвинулось.
  - Ошибки тени, фильтр rc **0**, письмо ушло: нет файла / битый JSON / нет `weights` / `weights` список / каталог вместо файла → заголовок `X-MKMG-Model: error`. Файл ~8 МиБ с валидными `kind`/`weights` → rc 0 за **0.037** с, вердикт `spam 0.525`. Веса `NaN`/`Infinity` → rc 0, заголовок `X-MKMG-Model: ham nan shadow`, в `verdicts.score` на SQLite **NULL**. Настоящий `_load` по умолчанию `/var/lib/mkmg/model/model.json` (файла нет) → `error` / `FileNotFoundError`. `chmod 0` на Windows чтение не закрыл — отказ прав здесь не воспроизведён; в коде `OSError` ловит тот же `except`.
  - Подделка: входящее `X-MKMG-Model: spam 0.999 shadow` при `shadow` off в доставке заголовка модели **нет**, `0.999` нет. При on — только свой `ham 0.000 shadow`. `add_headers` снимает все `X-MKMG-*`.
  - Правило «header `X-MKMG-Model` ~ spam → block»: без подделки, модель `ham` → доставок **1**; с поддельным заголовком → доставок **0**. Стартовый набор такого правила не содержит. Факты правил строятся из исходного `raw` (`dispatch.py:106`); настоящий заголовок модели ставится позже, в `add_headers`.
  - Признаки: ключи `bias`, `dir:in`, `size_log`, `sa_score`, `sa:BAYES_99`, `sa:URIBL_BLACK`, `mime:ok`, `antivirus:clean`, `spf:fail`. Из `detail` SA отброшены `user@example.org`, `Hello World`, `<script>`. Числа вложений и типов в словаре **нет**.
  - `labels.collect`: пустой журнал → `(0, 0, 0)`. Выпуск портала → `source='portal:owner@example.local'`; удаление по ссылке → `source='link:victim@example.local'`. В JSON признаков `@` нет. Повтор collect → `added` 0. Позднее действие человека меняет метку. После удаления строки `messages` новое действие всё равно меняет уже записанную метку. `cli:root` + спам → метка есть. `attachment` → метки нет.
  - Обучение, 20 строк, чётные ham / нечётные spam: train **16**, holdout **4**, метки отложенных `[0, 1, 0, 1]`, свои вероятности 0.1263 / 0.9043 / 0.1263 / 0.9043 → TP/FP/TN/FN **2/0/2/0**, отчёт тот же, FPR `0/2 = 0.000`. Повтор `fit` — те же веса. 19 меток и один класс → модели нет. `n=21` → train 17, holdout **4** (`int(21*0.2)=4`). `rows_by_time` идёт по `received_at`.
  - Миграция 0007 на SQLite: upgrade → таблица `labels`, колонки совпали с моделью, unique `gw_id`, индекс `ix_labels_received_at`, check `ck_labels_label`. `label='maybe'` на мигрированной базе → `IntegrityError`; на `create_all` → строка принята. Downgrade до 0006 снимает таблицу, повторный upgrade возвращает.
  - Валидатор `model.path`: `/var/lib/mkmg/model/model.json` принят; `relative.json`, `/var/../etc/passwd`, пустая строка, `C:/Windows/x`, путь с `..` — отказ. Хвостовой пробел срезается. Дефолт `model.shadow` = `off`.
  - Консоль: GET `/config/spam?tab=options` en 200, «Spam model in shadow mode» / «Model file». Вход `lang=ru`: «Модель спама в теневом режиме», «Файл модели», пояснение на русском, английских подписей нет. POST с `model.path=relative.json` → **400**. Смена `model.shadow` пишет `audit`. Поиск `alert(` / `confirm(` / `prompt(` в новых файлах — пусто. В новых тестах адреса `example.local` / `example.org`.
- Стенд Cursor не открывал. 112/112 из REPORT — без SSH. Права 644 / каталог mkmg:mkmg 755 на Linux здесь не смотрел: `os.chmod(..., 0o644)` на Windows дал `0o100666`.
- `tools\graphify.ps1 update .` → **1888** узлов, **4438** рёбер.

---

## Находки

### критично

Нет. На разобранных отказах модели письмо не пропадает и не уходит в 75: нет файла, битый JSON, нет весов, каталог вместо файла, NaN в весах → rc 0 и доставка (или то же решение стартера). Модель `spam` на чистом письме доставку не отменяет; модель `ham` на SA 9.5 блок не снимает.

### важно

1. **В `labels.source` попадают адреса ящиков**  
   `src/gw/model/labels.py:43,53`, `src/gw/web/core.py:173-174`, `src/gw/web/pages_session.py:225`, `src/gw/web/quarantine.py:107`  
   Суть: ТЗ п. 2 и ADR-0015 п. 2 — таблица `labels` без адресов. Collect пишет `source=actor` как есть. Портал кладёт UPN (`portal:owner@…`), ссылка из сводки — адрес получателя (`link:victim@…`). Это персональные данные рядом с меткой, хотя для обучения нужен только факт «человек / не system».  
   Доказано: collect после действий `portal:owner@example.local` и `link:victim@example.local` → в строках `labels.source` эти значения, в JSON признаков `@` нет.  
   Предлагаю: в `source` писать класс источника (`console` / `portal` / `link` / `cli`) без адреса; сам actor оставить в `actions_log`. Тест: после выпуска с портала и по ссылке в `labels` нет `@`.

2. **Признаки не содержат числа вложений и их типов**  
   `src/gw/model/features.py:17-31`, ADR-0015 п. 2  
   Суть: ADR перечисляет «число вложений и их типы» среди признаков. `feat.build` берёт только вердикты, размер и направление. В `messages`/`verdicts` списка вложений нет; collect письмо не читает. Отчёт и CHANGELOG это расхождение с ADR не называют.  
   Доказано: `feat.build(...)` → ключи без `att_count` / типов; разбор функции.  
   Предлагаю: либо писать счётчики вложений в момент фильтра (без имён файлов и без текста), либо поправить ADR-0015 п. 2, что вложения в признаки не входят.

### мелочь

1. **Модель SQLAlchemy не повторяет CHECK миграции**  
   `src/gw/db/models_model.py:20`, `src/gw/migrations/versions/0007_labels.py:31`  
   ТЗ п. 6: модель совпадает с миграцией. Колонки совпали. В миграции есть `ck_labels_label` (`spam`/`ham`), в ORM — нет. Юнит-тесты поднимают схему через `create_all`.  
   Доказано: мигрированная SQLite отвергла `label='maybe'`; `create_all` приняла.  
   Предлагаю: `CheckConstraint` на `Label`, как у `messages.direction`.

2. **`load()` пропускает NaN/inf в весах**  
   `src/gw/model/logistic.py:102-108`, `src/gw/model/shadow.py:40-42`  
   ТЗ п. 1 перечисляет NaN/inf среди отказов, после которых письмо идёт. Письмо идёт. Файл читается, `predict` даёт NaN, в заголовке `ham nan shadow`. Отправитель файл модели не пишет; сломанный train или ручная правка — да.  
   Доказано: фильтр rc 0, заголовок `ham nan shadow`, строка вердикта `ham` / score NULL.  
   Предлагаю: при загрузке отвергать нечисловые и неконечные веса (`ValueError` → `model: error`).

3. **Тест «решение не меняется» смотрит только блок SA 9.5**  
   `tests/test_model.py:123-128`  
   Сравниваются два прогона с score 9.5 (стартер и так блокирует). Письмо, которое модель называет spam при низком SA, в этом тесте не проверяется на доставку. На прогоне ревью чистое письмо при модели «всегда spam» доставилось.  
   Предлагаю: в том же тесте SA 0.1 и веса «всегда spam» → доставка как при `shadow` off.

4. **Правило `header` видит поддельный `X-MKMG-Model`**  
   `src/gw/mail/dispatch.py:106`, `src/gw/rules/objects.py:104-108`, `src/gw/mail/filter.py:61-76`  
   На выдаче подделка снимается. Правила читают исходный `raw`, настоящий заголовок модели туда ещё не попал. Своё правило на это поле отправитель включает сам. Стартовый набор заголовки не матчит. То же уже верно для любого заголовка, не только модели.  
   Доказано: правило block по `X-MKMG-Model` ~ spam; без подделки доставок 1, с подделкой 0.  
   Предлагаю: для фактов правил снимать `X-MKMG-*` так же, как при выдаче; либо запретить объекты `header` на `X-MKMG-*`.

5. **CLI `skipped` всегда пишет «message already purged»**  
   `src/gw/cli_model.py:23`, `src/gw/model/labels.py:49-50`  
   `skipped` ещё и когда письмо на месте, а вердиктов уже нет.  
   Предлагаю: нейтральная формулировка.

6. **Доля отложенной выборки через `int(n * 0.2)`**  
   `src/gw/model/logistic.py:82`  
   Для n=20 ровно 20 %. Для n=21 holdout **4** (19 %). На отчёт этапа не влияет: строитель учит от 20.  
   Доказано: `fit` на 21 строке → train 17, holdout 4.  
   Предлагаю: `max(1, round(n * 0.2))` или явно записать в ADR усечение вниз.

7. **`docs/SKELETON.md` без `0007` и таблицы `labels`**  
   `docs/SKELETON.md:14-15`  
   Модули этапа 7 в скелете есть. Строка `models.py` обрывается на `user_lists`; строка `migrations/` — на `0006_console`.  
   Предлагаю: дописать `models_model.py` / `labels` и `0007_labels`.

8. **`docs/handoff/CURRENT.md` не сдвинут с этапа 5**  
   `docs/handoff/CURRENT.md:1-12`  
   PLAN.md §9: перед сдачей этапа обновляют CURRENT. На ветке этапа 7 файл не менялся, срез по-прежнему «этап 5 / `feature/stage5-console`».  
   Предлагаю: срез 0.7.0, ветка, хвосты этапа 7, старт проверяющего.

9. **`--out` у `mkmg model train` не проверяется как `model.path`**  
   `src/gw/cli_model.py:45,56-58`, `src/gw/settings/model_defs.py:8-10`  
   Консоль и реестр требуют абсолютный путь без `..`. CLI пишет куда указали, после root делает `runuser` с `cwd=/`. Относительный `--out model.json` окажется в `/model.json`. Письмо это не держит. На Linux права 644 в коде выставляются; на этой машине не проверялись.  
   Предлагаю: тот же `_abs_path`, что у настройки.

10. **PLAN.md §7: у `labels` нет поля «сила»**  
    `src/gw/db/models_model.py:13-26`, PLAN.md §7  
    В минимуме таблиц: «метка, источник, сила». ADR-0015 п. 1 силу не требует, в схеме её нет.  
    Предлагаю: либо колонка/константа силы, либо строка в ADR, что сила на этом этапе не хранится.

---

## Что сверилось с ТЗ и держится

1. **Тень.** `filter.run` зовёт `shadow.verdict` и только дописывает вердикт. `dispatch._verdicts` отбрасывает `model`. Заголовок `X-MKMG-Model` ставится вместе с остальными `X-MKMG-*`. `model.shadow` по умолчанию `off`. Любое исключение в `verdict` → `model: error`, фильтр не выходит в 75. Правила стартера вердикт модели не читают: в `WHAT_TYPES` нет типа model.
2. **Подделка на выдаче.** Все `X-MKMG-*` снаружи снимаются, в том числе `X-MKMG-Model`.
3. **Признаки.** Текста, темы, адресов в JSON нет. Имена тестов SA — только `[A-Z0-9_]{1,40}`. Вердикт самой модели в обучение не входит.
4. **Метки.** Только `release`/`delete`, только `spam;%`, `system` отсечён, expire меток не даёт. Последнее действие человека побеждает. Повторный collect пустой. Уже собранная метка переживает удаление письма.
5. **Обучение.** Последние 20 % по `received_at` при n=20. Детерминизм. Отказ при <20 и при одном классе в train. Числа отчёта на 20 строках сошлись с ручным счётом 2/0/2/0.
6. **CLI.** `labels` и `model` в `DB_COMMANDS` — root перезапускает от `mkmg`. `install.sh` создаёт `/var/lib/mkmg/model` mkmg:mkmg 755. `uninstall.sh --purge` снимает `/var/lib/mkmg`.
7. **Миграция.** upgrade/downgrade, колонки = ORM. Check на `label` — в миграции (находка мелочь 1).
8. **Консоль.** Поля на Spam Detector → Options, ru на месте, валидатор пути, аудит смены `model.shadow`. Каталог i18n тест зелёный.
9. **Мутации.** 1 / 1 / 1 / 1 — как в REPORT.

Направление по порту, конверт vs заголовок, 550 вместо 450 на этом diff не ломались. Соседей стенда Cursor не проверял. Bayes и `sa-update` этап не включает (ADR-0015 п. 5).

---

Итог раунда 1: **0 критично / 2 важно / 10 мелочь**.

✅ Проверено автоматически: ruff чисто; pytest 265 passed, 1 skipped; мутации 1 / 1 / 1 / 1; `bash -n` трёх скриптов = 0; локальные прогоны тени, отказов модели, подделки заголовка, меток, holdout 2/0/2/0, миграции 0007, консоли ru; `graphify.ps1 update .`.

👀 Требует ручной проверки: стенд (Cursor не заходил) — гейт 112, файл модели 644, каталог mkmg:mkmg 755, `labels`/`model` от root, соседи; UI глазами на Spam Detector → Options. Приёмка — человек.

---

# REVIEW: этап 7, раунд 2

Исполнитель: Cursor (проверяющий). Автор кода: Claude.
ТЗ: `docs/cursor/TASK-cursor-review-stage7-round2.md`.
Предмет: последний коммит `924db31` на `feature/stage7-model` (diff от `ed9b4a0`). `HEAD` = `924db31`. ADR-0015 смотрел в `main`: `git show main:docs/adr/0015.md` (уточнение в `53ee992`; в дереве ветки файла ADR нет). Версия 0.7.0.
Время: 20.12.2026, 07:05 МСК.
Код не правился. Мутации — правка на месте, затем `git checkout -- <файл>`. Коммит не делался, стенд не трогался. Раунд 1 выше не менялся. Дописан только этот раздел.

Дерево на старте чистое. После мутаций `git status` снова чистый (кроме этого отчёта).

## Команды и сырые числа

- `git diff ed9b4a0...HEAD --shortstat`: **12** файлов, **249** insertions, **14** deletions.
- `tools\verify.ps1` в этом worktree не запускался: нет `C:\Code\MKMG-s7\.venv`, скрипт создал бы его. Тот же гейт (ruff + pytest) на `C:\Code\MKMG\.venv` и `PYTHONPATH=src`: ruff «All checks passed»; pytest **273 passed, 1 skipped** (`tests/test_console_ops.py:220`, POSIX only), 1 warning (`StarletteDeprecationWarning`), 72.55 с. Совпало с REPORT (273). `tests/test_model.py`: **16 passed**.
- Мутации (каждая — правка → полный pytest → откат файла):
  1. `dispatch.dispatch`: факты снова из исходного `raw` (убран `add_headers(raw, [])`) → **1 failed, 272 passed, 1 skipped**. Упал `test_rules_do_not_see_planted_mkmg_headers` (`len(sm.calls)` **0 != 1**).
  2. `labels.collect`: `source` снова `a.actor` → **1 failed, 272 passed, 1 skipped**. Упал `test_label_source_is_a_kind_never_an_address` (`portal:owner@…` / `link:victim@…` / `admin` вместо `portal` / `link` / `console`).
- `"C:\Program Files\Git\bin\bash.exe" -n scripts/install.sh` → **0**; `uninstall.sh` → **0**; `verify.sh` → **0**.
- Локально (не стенд), без записи в репозиторий:
  - `source_kind`: `portal:owner@example.local` → `portal`; `link:victim@example.local` → `link`; `cli:root` → `cli`; `web:admin` (так пишет консоль, `web/core.py:173-174`) → `console`; `admin` → `console`. Collect четырёх действий → источники `portal` / `link` / `console` / `cli`; `@` в `source`+`features` **нет**.
  - Повторный collect после ручной подмены уже записанного `source` на `portal:owner@example.local` (метка та же) → `added 0, changed 0`, в строке снова адрес. Код: `labels.py:48-52` пишет `source` только при смене метки.
  - Признаки `feat.build`: ключи `bias`, `dir:in`, `size_log`, `sa_score`, `sa:BAYES_99`, `sa:URIBL_BLACK`, `mime:ok`, `antivirus:clean`, `spf:fail`, `dkim:pass`. Счётчиков вложений нет.
  - `load()`: веса `nan` / `inf` / `-inf` / `"1"` / `True` / `False` → `ValueError`; порог `0`, `1`, `1.5`, `True`, `"0.5"`, `NaN` → `ValueError`; порог `0.5` читается. `shadow.verdict` на тех же битых файлах → `model: error` / `ValueError`, без исключения наружу; годный файл → `ham 0.4779`.
  - Holdout: n=20 → 16/4; n=21 → 17/4 (`round(4.2)=4`); n=23 → 18/5 (`round(4.6)=5`).
  - `create_all`: `label='maybe'` → `IntegrityError` `ck_labels_label`.
  - Правила: `Subject` ~ hello → доставок **0**; `Subject: other` → **1**; то же + подложенный `X-MKMG-Model` → **1**; `hello` + подложенный заголовок → **0**; `X-Custom: keep-me` → **0**, и с подложенным `X-MKMG-ID` тоже **0**. Сложенный `X-MKMG-Model` снимается, обычное письмо доставлено. `add_headers` оставляет `Subject` / `From` / `X-Custom`.
  - `_abs_path`: `/var/lib/mkmg/model/model.json` принят; `relative.json`, `/var/../etc/passwd`, пустая строка, `C:/Windows/x` — отказ. CLI `--out` зовёт тот же `_abs_path` (`cli_model.py:48-50`).
- `git show main:src/gw/migrations/versions/0007_labels.py` → файла на `main` нет. Этап 7 в `main` не влит (`main` = `6d3e5ee`). Стенд Cursor не открывал: пустая ли сейчас таблица `labels` — из ТЗ и REPORT («меток 0» после гейта), без SSH.
- `tools\graphify.ps1 update .` → **1909** узлов, **4471** рёбер.

## Закрытие находок раунда 1

| № р1 | Суть | Статус | Доказательство |
| --- | --- | --- | --- |
| важно 1 | в `labels.source` адреса | закрыто для новой записи | `source_kind` + collect → только `portal`/`link`/`cli`/`console`; тест без `@`. Хвост уже записанных строк — мелочь 1 ниже |
| важно 2 | вложения в признаках vs ADR | закрыто | ADR-0015 в `main`: вложения не входят; `feat.build` их не считает |
| мелочь 1 | CHECK на `Label` | закрыто | ORM `ck_labels_label`; `create_all` отверг `maybe` |
| мелочь 2 | NaN/inf в весах | закрыто | `load` → `ValueError`; тень → `model: error` |
| мелочь 3 | тест «всегда spam» на чистом письме | закрыто | `test_model_calling_spam_never_stops_a_clean_message`: SA 0.1, доставок 1 и без тени, и с ней |
| мелочь 4 | правило видит поддельный `X-MKMG-Model` | закрыто | факты из `add_headers(raw, [])`; подделка не блокирует; мутация → 1 FAIL. Обычные `Subject`/`X-Custom` живы |
| мелочь 5 | текст `skipped` | закрыто | «message or its verdicts already purged» |
| мелочь 6 | `int(n * 0.2)` | закрыто | `round`; тест n=21 и n=23 |
| мелочь 7 | SKELETON без `0007` / `labels` | закрыто по составу | строки есть; разметка сломана — мелочь 2 |
| мелочь 8 | `CURRENT.md` не сдвинут | не закрыто | срез по-прежнему этап 5 / `feature/stage5-console` |
| мелочь 9 | `--out` не как `model.path` | закрыто | `_abs_path`; отказ rc 2 |
| мелочь 10 | «сила» в PLAN §7 | закрыто | уточнение ADR-0015: сила не хранится, равный вес |

## Миграция 0007 на месте (`source` 320 → 16)

Согласен при двух условиях ТЗ: ревизия не в `main` (проверено: файла `0007` на `main` нет) и на уже накатанной базе строк нет либо колонка длиннее 16 никому не мешает. Новая установка получит `String(16)`. Уже применённый `0007` Alembic повторно не гоняет: на стенде колонка останется той, что создали при первой выкладке этапа (после р1 — 320), пока базу не пересоздадут. Код пишет вид источника длиной ≤ 7, обе ширины принимают запись. Если на стенде остались старые строки с адресом в `source` длиннее 16, смена файла миграции их не укоротит и не сотрёт.

## Находки

### критично

Нет. Тень по-прежнему не решает судьбу письма: битые веса и порог → `model: error`, фильтр не бросает исключение.

### важно

Нет.

### мелочь

1. **Повторный collect не снимает адрес из уже записанного `source`**  
   `src/gw/model/labels.py:48-52`  
   Суть: ADR-0015 (уточнение) — в `labels.source` только вид источника. Новые строки такие. Если строка уже есть и метка та же, `source` не переписывается.  
   Доказано: после collect строка с `portal`; подмена `source` на `portal:owner@example.local`; повторный collect → `changed 0`, адрес на месте.  
   Предлагаю: при существующей строке всегда приводить `source` к `source_kind` (и считать это `changed`, если значение другое). На пустой таблице не проявляется.

2. **`docs/SKELETON.md`: при дописывании этапа 7 сломана разметка**  
   `docs/SKELETON.md:14-15`  
   Было `` `user_lists` `` и `` `0006_console` ``. Стало `` `user_lists; `models_model.py` `` и `` `0006_console, 0007_labels` `` — закрывающие кавычки съехали. Состав (`labels`, `0007`) на месте.  
   Предлагаю: закрыть код как `` `user_lists`; `models_model.py` — `labels` `` и `` `0006_console`, `0007_labels` ``.

3. **`docs/handoff/CURRENT.md` по-прежнему срез этапа 5**  
   `docs/handoff/CURRENT.md:1-12`  
   Находка р1 мелочь 8. В коммите р2 файл не менялся. PLAN.md §9: перед сдачей этапа обновляют CURRENT.  
   Предлагаю: срез 0.7.0, ветка `feature/stage7-model`, хвосты этапа 7, старт проверяющего.

4. **Тест подделки задаёт `pattern`, движок читает `regex`**  
   `tests/test_model.py:188`, `src/gw/rules/objects.py:108`  
   Ключ `pattern` отбрасывается, остаётся пустой regex; `re.search("")` истинен на любой строке. Тест всё равно краснеет, если правила снова видят `X-MKMG-Model`: мутация 1 уронила его. Смысл «поле ~ spam» тест не проверяет.  
   Предлагаю: в YAML `regex: spam`.

## Что сверилось с ТЗ раунда 2

1. **`labels.source`.** Новая запись — только четыре вида, `@` нет. Консольный actor `web:…` падает в `console` (префикс не из `SOURCE_KINDS`).
2. **ADR-0015 п. 2 и уточнение.** Признаки: счёт и тесты SA, MIME/AV/SPF/DKIM, размер, направление. Вложений, текста, темы, адресов нет. «Сила» в схеме нет, в ADR сказано.
3. **Мелочи р1 из списка ТЗ** — см. таблицу; живые проверки load / CHECK / holdout / `--out` / skipped / обычные header-правила.
4. **Миграция на месте** — согласен при невлитом этапе; оговорка про уже накатанный стенд выше.
5. **Мутации.** 1 / 1.

Направление по порту, конверт vs заголовок, 550 вместо 450 на этом diff не ломались. Соседей стенда Cursor не проверял.

---

Итог раунда 2: **0 критично / 0 важно / 4 мелочь**. Из р1 не закрыта мелочь 8 (`CURRENT.md`); она же мелочь 3 этого раунда.

✅ Проверено автоматически: ruff чисто; pytest 273 passed, 1 skipped; мутации 1 / 1; `bash -n` трёх скриптов = 0; локальные прогоны `source_kind`/collect, load+shadow на битых весах и пороге, holdout, CHECK, header-правила на `Subject`/`X-Custom` и подделке `X-MKMG-*`; `graphify.ps1 update .`.

👀 Требует ручной проверки: стенд (Cursor не заходил) — ширина `labels.source` после уже накатанного 0007, пустая ли таблица, гейт 112; UI Spam Detector → Options. Приёмка — человек.
