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
