# Handoff — MK MG

## Срез 19.12.2026 МСК

**Этап 0 — `РЕАЛИЗОВАНО НО НЕ ПРИНЯТО`** (в `main`, запушен). **Этап 1a — `РЕАЛИЗОВАНО НО НЕ ПРИНЯТО`**, влит в `main` и запушен по команде владельца 19.12 («после проверки курсора мержи и пушь»). Версия 0.1.0.

**Кто что делает**

| Агент | Задача | Ветка | Файлы |
| --- | --- | --- | --- |
| Claude | этап 1b: приём и AD | feature/stage1b-receive | src/, deploy/, scripts/, tests/ |
| Cursor | проверка 1b | — (только чтение) | `docs/agent_reports/stage1b/REVIEW.md` |

**Этап 1b — `В РАБОТЕ` → на проверке Cursor**, ветка `feature/stage1b-receive`, версия 0.2.0 (не влита, не запушена). ADR-0010.

**Стенд (19.12 ~21:40 МСК, 0.2.0):** postfix 25/26, `mkmg-policy` (список AD: 275 адресов, выкачка каждые 15 мин), `mkmg-web`, `mkmg-test-sink`; оба next hop → sink. Подробно — `docs/STAND.md`, раздел «MK MG 1b».

**Проверено:** `tools/verify.ps1` — ruff чисто, pytest 67 passed. Стенд: `scripts/verify.sh --rcpt claude-user@<домен лаборатории>` — **27 passed, 0 failed**: вход до sink с `X-MKMG-ID`, trace (БД + журнал до `relay=…:2526`); неизвестный адрес 450 → после выкачки 550; чужой домен на 25 → 554; выход через 26 → sink, direction=out; AD недоступен → выкачка отвергнута, известный ящик принимается и доставляется; БД остановлена → 450, фильтр → 75; после старта БД приём и доставка; счёт 4 принято = 4 в sink, 0 в очереди; синтетика удалена. Мутация (`ad.recipient_check off`) → 24/27, 3 FAIL. Служба policy остановлена → 451. Соседи живы после каждой выкладки.

**Хвосты 1b**
- Проверка Cursor 1b (ТЗ `docs/cursor/TASK-cursor-review-stage1b.md`).
- DNSBL по умолчанию пуст (). Владелец хотел «как в первом шлюзе» — значение из прежнего шлюза (Mail Proxy → Options → DNSBL Sites) у нас недоступно: задать `mkmg settings set dnsbl.sites …`.
- Свой Unbound для DNSBL — этап 2 (системный резолвер общего стенда не трогаем).
- SELinux enforcing: модуль для postfix (порт 26, `var_lib_t`) и pipe из `/opt/mkmg` — до пилота.
- LDAPS на DC лаборатории нет → `ad.security none` только на стенде.
- 25/26 в firewalld не открыты (снаружи стенда не принимает) — открыть отдельным шагом по слову владельца.
- Сообщение LinuxOps про `linuxops-browser.path` не доставлено.
**Не делать**
- Не занимать 25/26 до этапа 1b (ответ на вопрос 15 уже есть — можно на 1b).
- Не трогать LinuxOps.Web, MK FW, nginx, cockpit, netstub, контроллер домена; `firewall-cmd --reload`; SELinux-режим хоста.
- Стенд не шлёт почту наружу.

**Старт следующего агента:** этот файл → CLAUDE.md → PLAN.md → docs/SKELETON.md → `graphify query`.