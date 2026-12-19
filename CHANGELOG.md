# CHANGELOG

## 19.12.2026 МСК — этап 1a: каркас (0.1.0, ветка feature/stage1a-skeleton)

- Пакет `mkmg` (Python 3.12): конфиг до старта, `gw_id`, модели `messages/recipients/settings/audit`, миграция Alembic 0001.
- Реестр настроек: подписи/пояснения en+ru, тип, единицы, диапазон, дефолт; `set` проверяет и пишет аудит.
- `/health` (200/503 по БД) на `127.0.0.1:8600`; CLI `mkmg`.
- `install.sh`/`uninstall.sh`: PostgreSQL по сокету без пароля, venv-релизы с откатом, без firewalld, без 25/26. ADR-0009.
- Выложено на стенд: health ok; соседи (sshd, nginx, LinuxOps.Web, MK FW, guacd, cockpit) живы; RAM стенда 5.7 ГБ.
- Тесты: 30, ruff чисто.

## 19.12.2026 МСК — этап 0: ответы владельца, осмотр стенда, проверка р.2–3

- Ответы владельца: только лаба (прод недоступен); на краю DNSBL на подключении + лимиты на IP; порты 25/26 стенда можно занимать; remote — GitHub.
- Осмотр стенда: 25/26 свободны, почтового ПО нет, SELinux permissive, RAM впритык под ClamAV; причина падения сети — юнит LinuxOps `linuxops-browser.path` (передано в LinuxOps).
- Исправления по проверке Cursor р.2 (1a без 25/26, install по этапам, 450 при лежащей БД в ADR-0002, `*.sql` в `.gitignore`) и р.3 (handoff, CHANGELOG, AD в STAND).
- Этап 0 — `РЕАЛИЗОВАНО НО НЕ ПРИНЯТО`.

## 19.12.2026 МСК — этап 0: исправления по проверке Cursor (р.1)

- Одно условие закрытия этапа 0 (PLAN.md §8): ответы 1–3, 9, 11, 12 + осмотр стенда; тестовое письмо — критерий этапа 1b.
- RCPT: недоступна БД → 450, не 550 (§6, проверка 1b).
- Вопрос 15 (порты 25/26, тестовый домен) — в плане, вход в этап 1b.
- Приёмка §9 под текущие роли; install-ready по этапам (консоль — с этапа 5).
- `.gitignore`: дампы, `real-mail/`, `!.env.example`; CLAUDE.md: строка git, одна строка стенда.
- Стенд: у ВМ не поднята сеть (NetworkManager), осмотр отложен.

## 19.12.2026 МСК — этап 0: репозиторий и документы

- git-репозиторий, `.gitignore` (секреты, venv, `graphify-out/`, `tools/.cache/`, реальная почта).
- PLAN.md v3: шлюз заменяет первый шлюз; интерфейс консоли en/ru; роли — пишет Claude, проверяет Cursor; правило «стенд общий — соседей не ломать».
- CLAUDE.md и `.cursor/rules/` — метод из MK FW, адаптирован.
- graphify: хук `.claude/hooks/graphify-gate.ps1`, обёртка `tools/graphify.ps1`.
- `docs/OPEN_QUESTIONS.md`, `docs/STAND.md`, `docs/handoff/CURRENT.md`, ADR-0001…0008.
- Презентация `docs/presentation/` (по v2, устарела — см. её README).