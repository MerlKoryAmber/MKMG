# MK MG — почтовый шлюз

Пограничный почтовый шлюз на месте первого шлюза: приём SMTP, проверка получателя в AD, SpamAssassin/ClamAV/DNSBL (каталог открытых списков, веса и коды ответа; два порога — отказ при подключении и вес для правил; отказы при приёме — в Центре отслеживания)/SPF/DKIM/DMARC, признак макросов Office для правил, правила с явной областью применения (действия: метка темы, удаление заголовка, другой получатель, узел доставки, Bounce/Drop, метка; порядок — перетаскиванием; конструктор: правило из объектов, действия — объекты), свои баллы SpamAssassin в консоли, модель спама в консоли (обучение, применение, влияние через правила, сверка с SpamAssassin, порты обучения для спама и обычных писем, список отправителей для обучения, отметки «спам» / «не спам» в Центре отслеживания),  три карантина, исходящие, веб-консоль (английский по умолчанию, русский переключением), сеть и время сервера в консоли с автоматическим возвратом, терминал сервера в отдельном окне (по умолчанию выключен), все порты (почта, обучение, консоль) в вебе.

Статус: **этап 1a** — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (в `main`); **этап 1b** (приём на 25/26, список ящиков из AD, фильтр с `gw_id`, доставка на следующий узел) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (в `main`); **этап 2** (ClamAV, SpamAssassin, SPF/DKIM, вердикты, hold вируса и битого MIME) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (в `main`). Порты (настраиваются в вебе): 25 вход, 26 выход, 8006 консоль; внутренние: `127.0.0.1:10040` policy, `127.0.0.1:8600` `/health`, `127.0.0.1:5353` резолвер проверок, `127.0.0.1:3310` clamd, `127.0.0.1:783` spamd. **Этапы 3–4** (правила с решением по получателю, стартовый набор, карантин в зашифрованных файлах, выпуск, сводка) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО (в `main`). **Этап 8** (укрепление: MIME-лимиты, сторож фильтра, модуль SELinux, бэкап, метрики, прогоны отказов и нагрузки) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО. **Этап 7** (метки из выпуска/удаления спама, модель в тени — решение не меняет; `mkmg model train`) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО. **Этап 6** (исходящие: DKIM, дисклеймер, уведомления и копии, маршруты, лимит по домену) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО; ключ DKIM: `mkmg dkim keygen --selector mkmg` (root) или консоль → Mail Proxy → DKIM. **Этап 5** (консоль HTTPS на 8006, меню, роли прежнего шлюза, портал владельца ящика) — РЕАЛИЗОВАНО НО НЕ ПРИНЯТО. Первая учётная запись консоли: `mkmg users add admin --role admin`. Настройки — `mkmg settings`, правила — `mkmg rules export > r.yaml` / `mkmg rules import r.yaml --apply` / `mkmg rules test письмо.eml --to …`, карантин — `mkmg quarantine list/release/delete`, конфиг Postfix — `mkmg postfix apply`, проверок — `mkmg checks apply`, поиск письма с вердиктами — `mkmg trace gw-…`; задержанные письма — карантин: `mkmg quarantine list`, выпуск `mkmg quarantine release ID` (вирус — только с `--virus-confirmed`), удаление `mkmg quarantine delete ID`; hold Postfix (`postqueue -p`, `postsuper -H`) — только пока в БД нет правил.

## Разработка

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify.ps1 -Setup
```

## Установка (AlmaLinux 10)

```bash
bash install.sh --wheel mkmg-<версия>-py3-none-any.whl [--open-firewall] [--test-sink] [--dev-passwordless on|off]
#   из dist\mkmg-<версия> (tools\package.ps1) или scripts/ git-дерева; --open-firewall — порты почты и консоли в firewalld (без reload);
#   --dev-passwordless on — ТОЛЬКО ЛАБА: консоль открывается сразу под первой включённой учёткой admin (после «Выйти» —
#   кнопки «Войти как …»), красная плашка, вход в аудите;
#   хранится в /etc/mkmg/mkmg.env между обновлениями, выключение — --dev-passwordless off; блокировка после
#   неверных паролей кнопок не касается (пароль не спрашивается), портал владельца ящика режимом не затронут;
#   --test-sink — только лаборатория (приёмник на 127.0.0.1:2526)
mkmg settings list --lang ru                   # под root команды БД выполняются от пользователя mkmg
mkmg settings set mail.hostname mx.example.local
mkmg settings set mail.relay_domains example.local
mkmg checks apply                              # SpamAssassin, freshclam (av.update_mirror), Unbound (dns.mode)
mkmg postfix apply && systemctl enable --now postfix
echo -n '<пароль служебной учётки AD>' > /etc/mkmg/ad.secret; mkmg ad sync
mkmg users add admin --role admin               # затем https://<хост>:8006/ — дальше всё в консоли
```

## Эксплуатация (этап 8, ADR-0016)

```bash
mkmg doctor                      # права и владельцы ключей и секретов
mkmg metrics                     # очередь и исходы в формате Prometheus (таймер пишет /var/lib/mkmg/metrics/mkmg.prom)
mkmg backup run                  # root: база + /var/lib/mkmg + /etc/mkmg в backup.dir, проверка, чистка старых (таймер 03:30)
mkmg backup check /var/backups/mkmg/mkmg-<дата>-<время>
mkmg net show                    # сеть и время сервера (ADR-0029); правка — в консоли: Configuration → Network/Time
mkmg net revert                  # root: вернуть прежнюю сеть, пока новая ждёт «Оставить» (если консоль недоступна)
mkmg report daily --show         # показать ежедневный отчёт администратору, не отправляя (ADR-0027)
```

Бэкап содержит ключи (ключ шифрования карантина, DKIM, TLS) — держать на другом диске или шаре с доступом только root.

**Восстановление** (вручную, необратимо для текущих данных — сначала свежий `mkmg backup run`):

1. `mkmg backup check <папка>`; остановить приём и таймеры: `systemctl stop postfix mkmg-policy mkmg-web mkmg-console
   mkmg-metrics.timer mkmg-backup.timer mkmg-quarantine.timer mkmg-report.timer`.
2. База: `runuser -u postgres -- dropdb mkmg && runuser -u postgres -- createdb -O mkmg mkmg`,
   затем `runuser -u mkmg -- pg_restore -d mkmg <папка>/db.dump`.
3. Файлы: `tar -xzf <папка>/etc.tar.gz -C /etc` и `tar -xzf <папка>/data.tar.gz -C /var/lib`,
   затем `restorecon -R /var/lib/mkmg`.
4. `mkmg db upgrade && mkmg postfix apply && mkmg checks apply`, запустить службы; `verify.sh` — только в лаборатории.

Проверки устойчивости (только лаборатория с `--test-sink`): `failtest.sh --rcpt <ящик>` — отказы AD, базы, диска
карантина, ClamAV, DNS со сверкой числами; `loadtest.sh --rcpt <ящик> --rate 20 --seconds 60` — нагрузка.

Шрифт Inter (`src/gw/web/static/fonts`) — SIL Open Font License 1.1, копия из MK 2FA.
Карта кода: [docs/SKELETON.md](docs/SKELETON.md).

- План: [PLAN.md](PLAN.md)
- Метод работы агентов: [CLAUDE.md](CLAUDE.md)
- Срез и хвосты: [docs/handoff/CURRENT.md](docs/handoff/CURRENT.md)
- Открытые вопросы: [docs/OPEN_QUESTIONS.md](docs/OPEN_QUESTIONS.md)
- Решения: [docs/adr/README.md](docs/adr/README.md)
- Руководство: [правила KAM и обновление правил антиспама](docs/guide/kam.md), [архивы во вложениях](docs/guide/archives.md),
  [макросы Office и отметки для модели](docs/guide/macros.md),
  [карантин по ссылке из письма, тексты писем](docs/guide/quarantine-link.md),
  [карантин: список, письмо, вложения, телефон](docs/guide/quarantine-view.md),
  [импорт настроек из прежнего шлюза и условия «все», «ни один»](docs/guide/import.md),
  [отказы при приёме](docs/guide/refusals.md)
