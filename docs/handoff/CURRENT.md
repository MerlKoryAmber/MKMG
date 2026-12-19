# Handoff — MK MG

## Срез 19.12.2026 МСК

**Этап 0 — `РЕАЛИЗОВАНО НО НЕ ПРИНЯТО`** (в `main`, запушен). **Этап 1a — `В РАБОТЕ` → на проверке Cursor**, ветка `feature/stage1a-skeleton` (локально, не запушена — push кода по команде владельца). Версия 0.1.0.

**Кто что делает**

| Агент | Задача | Ветка | Файлы |
| --- | --- | --- | --- |
| Claude | этап 1a: код, выкладка | feature/stage1a-skeleton | src/, tests/, scripts/, deploy/, tools/, docs/ |
| Cursor | проверка 1a | — (только чтение) | `docs/agent_reports/stage1a/REVIEW.md` |

**Стенд (19.12, 0.1.0):** `mkmg-web` active, `/health` ok на 127.0.0.1:8600; PostgreSQL 16 (наш, peer по сокету); пользователь `mkmg`; `/opt/mkmg/current` → releases/0.1.0; firewalld не менялся; 25/26 не заняты. Соседи живы после выкладки (sshd, nginx, LinuxOps.Web 302, MK FW health 200, guacd, cockpit). RAM 5.7 ГБ (добавлена владельцем), mkmg-web ~60 МБ, postgres ~20 МБ. Тестовые записи `claude-test` удалены (settings 0, audit 0).

**Проверка Cursor р.1:** `docs/agent_reports/stage1a/REVIEW.md` — 0 / 3 / 12, мутации пойманы (4/1/1 failed); всё исправлено Claude, нужен р.2.

**Проверено:** `tools/verify.ps1` — ruff чисто, pytest 36 passed. На стенде: перевыкладка той же версии с новым wheel пересобрала релиз (sha256); сломанная 0.1.99 → health fail → откат на 0.1.0, health ok, rc=1; тестовый релиз удалён. На стенде: set вне диапазона → отказ (rc=2), set 14 → аудит; `settings list --lang ru`; БД остановлена → `/health` 503, запущена → ok; повторный install идемпотентен.

**Хвосты**
- Проверка Cursor 1a и исправления.
- Сеть стенда падает после перезагрузки (юнит LinuxOps `linuxops-browser.path`) — сообщение в сессию LinuxOps **не доставлено** 19.12; передать заново / владельцу.
- SELinux на стенде permissive — свои политики проверять по `ausearch` (этап 8).
- Вопросы 7, 14 — дефолты.

**Не делать**
- Не занимать 25/26 до этапа 1b (ответ на вопрос 15 уже есть — можно на 1b).
- Не трогать LinuxOps.Web, MK FW, nginx, cockpit, netstub, контроллер домена; `firewall-cmd --reload`; SELinux-режим хоста.
- Стенд не шлёт почту наружу.

**Старт следующего агента:** этот файл → CLAUDE.md → PLAN.md → docs/SKELETON.md → `graphify query`.