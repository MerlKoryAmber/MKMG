# MK MG — почтовый шлюз

Пограничный почтовый шлюз на месте первого шлюза: приём SMTP, проверка получателя в AD, SpamAssassin/ClamAV/DNSBL/SPF/DKIM/DMARC, правила с явной областью применения, три карантина, исходящие, веб-консоль (английский по умолчанию, русский переключением).

Статус: **этап 1a** — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (в `main`); **этап 1b** (приём на 25/26, список ящиков из AD, фильтр с `gw_id`, доставка на следующий узел) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (в `main`); **этап 2** (ClamAV, SpamAssassin, SPF/DKIM, вердикты, hold вируса и битого MIME) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (в `main`). Порты: 25 вход, 26 выход, `127.0.0.1:10040` policy, `127.0.0.1:8600` `/health`, `127.0.0.1:5353` резолвер проверок, `127.0.0.1:3310` clamd, `127.0.0.1:783` spamd. **Этапы 3–4** (правила с решением по получателю, стартовый набор, карантин в зашифрованных файлах, выпуск, сводка) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (в `main`). **Этап 7** (метки из выпуска/удаления спама, модель в тени — решение не меняет; `mkmg model train`) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО. **Этап 6** (исходящие: DKIM, дисклеймер, уведомления и копии, маршруты, лимит по домену) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО; ключ DKIM: `mkmg dkim keygen --selector mkmg` (root) или консоль → Mail Proxy → DKIM. **Этап 5** (консоль HTTPS на 8006, меню, роли прежнего шлюза, портал владельца ящика) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО. Первая учётная запись консоли: `mkmg users add admin --role admin`. Настройки — `mkmg settings`, правила — `mkmg rules export > r.yaml` / `mkmg rules import r.yaml --apply` / `mkmg rules test письмо.eml --to …`, карантин — `mkmg quarantine list/release/delete`, конфиг Postfix — `mkmg postfix apply`, проверок — `mkmg checks apply`, поиск письма с вердиктами — `mkmg trace gw-…`; задержанные письма — карантин: `mkmg quarantine list`, выпуск `mkmg quarantine release ID` (вирус — только с `--virus-confirmed`), удаление `mkmg quarantine delete ID`; hold Postfix (`postqueue -p`, `postsuper -H`) — только пока в БД нет правил.

## Разработка

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify.ps1 -Setup
```

## Установка (AlmaLinux 10)

```bash
bash install.sh --wheel mkmg-<версия>-py3-none-any.whl [--open-firewall] [--test-sink]
#   из dist\mkmg-<версия> (tools\package.ps1) или scripts/ git-дерева; --open-firewall — 25/26/8006 в firewalld (без reload);
#   --test-sink — только лаборатория (приёмник на 127.0.0.1:2526)
mkmg settings list --lang ru                   # под root команды БД выполняются от пользователя mkmg
mkmg settings set mail.hostname mx.example.local
mkmg settings set mail.relay_domains example.local
mkmg checks apply                              # SpamAssassin, freshclam (av.update_mirror), Unbound (dns.mode)
mkmg postfix apply && systemctl enable --now postfix
echo -n '<пароль служебной учётки AD>' > /etc/mkmg/ad.secret; mkmg ad sync
mkmg users add admin --role admin               # затем https://<хост>:8006/ — дальше всё в консоли
```

Шрифт Inter (`src/gw/web/static/fonts`) — SIL Open Font License 1.1, копия из MK 2FA.
Карта кода: [docs/SKELETON.md](docs/SKELETON.md).

- План: [PLAN.md](PLAN.md)
- Метод работы агентов: [CLAUDE.md](CLAUDE.md)
- Срез и хвосты: [docs/handoff/CURRENT.md](docs/handoff/CURRENT.md)
- Открытые вопросы: [docs/OPEN_QUESTIONS.md](docs/OPEN_QUESTIONS.md)
- Решения: [docs/adr/README.md](docs/adr/README.md)
