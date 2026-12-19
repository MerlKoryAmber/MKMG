# CHANGELOG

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