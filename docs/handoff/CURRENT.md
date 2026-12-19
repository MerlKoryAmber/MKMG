# Handoff — MK MG

## Срез 19.12.2026 МСК

**Этап 0 — `В РАБОТЕ`.** Кода нет. Ветка `main`, репозиторий локальный (remote — вопрос №11).

**Кто что делает**

| Агент | Задача | Ветка | Файлы |
| --- | --- | --- | --- |
| Claude | этап 0: docs, осмотр стенда | main (docs) | docs/*, PLAN.md, CLAUDE.md |
| Cursor | проверка этапа 0 (после готовности) | — | только чтение |

**Сделано**
- PLAN.md v3 (первый шлюз; UI en/ru; роли: пишет Claude, проверяет Cursor; «стенд общий»).
- CLAUDE.md, `.cursor/rules/` (Cursor — проверяющий), graphify (хук, обёртка).
- OPEN_QUESTIONS, STAND, ADR-0001…0008, README, CHANGELOG, `.gitignore`.
- Презентация `docs/presentation/` — по v2, устарела (переделка отложена владельцем).

**Хвосты**
- Стенд осмотрен 19.12 (docs/STAND.md): 25/26 свободны, почтового ПО нет, SELinux permissive, RAM впритык под ClamAV. Сеть падает после перезагрузки из-за юнита LinuxOps `linuxops-browser.path` — чинить в LinuxOps.
- Закрытие этапа 0 (канон PLAN.md §8): осмотр и вопрос 9 — есть; нужны ответы 1–3, 11, 12. Позже: 15 — до этапа 1b, 13–14 — до края/пилота.
- Проверка Cursor р.1: `docs/agent_reports/stage0/REVIEW.md` (критично 0 / важно 7 / мелочь 8) — исправлено Claude; нужен р.2.
- Хук graphify включится в новой сессии Claude.

**Не делать**
- Ничего не ставить на стенд до осмотра; порты 25/26 не занимать до ответа на №15.
- Не трогать LinuxOps.Web, MK FW, nginx, cockpit, контроллер домена; `firewall-cmd --reload`.
- Стенд не шлёт почту наружу.

**Старт следующего агента:** этот файл → CLAUDE.md → PLAN.md → docs/OPEN_QUESTIONS.md → docs/STAND.md.