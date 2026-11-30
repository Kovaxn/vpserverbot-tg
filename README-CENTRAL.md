# vpserverbot-tg — один Telegram-бот на все ваши серверы

Форк [vpsbot-tg](https://github.com/naffiziqbal/vpsbot-tg) (read-only монитор одного VPS),
переработанный в **централизованную**: бот крутится на одном, самом надёжном сервере («хаб»)
и следит за всеми машинами из конфига — себя локально, остальные по SSH тем же read-only
коллектором. Плюс добавлен детект **crash-loop'ов systemd-сервисов** — то, чего оригиналу
не хватало именно под ваши боты после переезда из tmux на systemd.

Коллектор `vpsbot-query` остался тем же выверенным read-only-скриптом с allowlist-командами:
ни одна команда из этого форка ничего не меняет на monitored-серверах (кроме файлов
базлайна самого коллектора в `/var/lib/vpsbot-query`).

```
                 ┌────────────── Telegram: один чат, один токен ──────────────┐
                 │   /fleet  ·  /health web1  ·  push-алерты [web1] …         │
                 └───────────────────────────▲────────────────────────────────┘
                                             │ long-polling
                                   ┌─────────┴─────────┐
                                   │  HUB (bot.py)     │  /etc/vpsbot/cluster.conf
                                   │  systemd vpsbot   │  /var/lib/vpsbot/history.db
                                   └───┬───────────┬───┘
                    sudo -n (локально) │           │ ssh, ключ только для
                                       ▼           ▼ одной read-only команды
                              ┌──────────┐  ┌──────────┐  ┌──────────┐
                              │ hub      │  │ web1     │  │ web2     │
                              │ vpsbot-  │  │ vpsbot-  │  │ vpsbot-  │
                              │ query    │  │ query    │  │ query    │
                              └──────────┘  └──────────┘  └──────────┘
```

## Состав файлов

| Файл | Где живёт | Что это |
|---|---|---|
| `bot.py` | хаб, `/opt/vpsbot/bot.py` | сам бот: конфиг, SSH fan-out, по потоку на сервер, алерты, графики |
| `vpsbot-query` | на **каждом** сервере (включая хаб), `/usr/local/sbin/` | root-коллектор, read-only, allowlist команд и аргументов |
| `vpsbot-ssh-wrapper` | monitored-серверы, `/usr/local/sbin/` | forced-command для ключа хаба: разрешает только вызов коллектора |
| `install.sh` | хаб | установка/обновление/удаление хаба |
| `install-agent.sh` | monitored-серверы | установка/удаление агентной части |
| `vpsbot-setup` | хаб | интерактивный ввод токена (как в оригинале) |
| `cluster.conf.example` | хаб → `/etc/vpsbot/cluster.conf` | **главный конфиг**: список серверов и настройки |
| `config.example` | каждый сервер → `/etc/vpsbot/config` | per-host настройки коллектора: `EXTRA_UNITS`, бэкапы, `SITE_EXPECT`… |
| `vpsbot.service` | хаб | systemd-юнит |

## 1. Установка хаба

Хабом делайте сервер, которому доверяете больше всего: он и мониторится, и мониторит.
Падение хаба = алерты молчат, поэтому хабу же ставьте dead-man's switch (см. §7) — тогда о
его смерти сообщит внешний сервис.

```bash
sudo bash install.sh          # из распакованной папки релиза (рекомендуется)
sudo vpsbot-setup             # токен бота → /etc/vpsbot/env
```

> Примечание: удалённая установка по умолчанию качает файлы из этого форка
> (`Kovaxn/vpserverbot-tg`) и требует закреплённый `VPSBOT_REF=<commit-sha|vX.Y.Z>`;
> ветки вроде `main` отклоняются, потому что код выполняется от root. Если используете
> свой форк, задайте `VPSBOT_REPO=<user>/<repo>` и положите туда актуальный
> `SHA256SUMS`. Либо запускайте `install.sh` из локальной папки — он сам найдёт
> соседний `bot.py` и сверит `SHA256SUMS`.

Установщик: создаёт пользователя `vpsbot`, кладёт код в `/opt/vpsbot`, sudo-правило
(только read-only коллектор), **генерирует ключ хаба**
`/var/lib/vpsbot/keys/id_ed25519` и печатает его pub-часть, создаёт
`/etc/vpsbot/cluster.conf` из примера, регистрирует systemd-юнит.

Затем отредактируйте `/etc/vpsbot/cluster.conf`:

```ini
[bot]
# токен/chat_id можно не указывать, если уже выполнен vpsbot-setup (/etc/vpsbot/env)
#heartbeat_url = https://hc-ping.com/<uuid>     # dead-man's switch хаба

[ssh]
user = vpsbot
port = 22
key = /var/lib/vpsbot/keys/id_ed25519

[server:hub]
type = local                  # сам хаб — локально, без SSH

[server:web1]
host = 203.0.113.10

[server:web2]
host = 198.51.100.22
#cpu_alert = 95               # персональный порог для web2 (необязательно)
```

## 2. Установка агента на каждый мониторимый сервер

Скопируйте **полную** папку релиза на целевой сервер (или `scp -r` с хаба `/opt/vpsbot/` —
там есть `vpsbot-query`, wrapper, `install-agent.sh`, `config.example` и `SHA256SUMS`;
агрегатор проверяет checksum перед установкой root-хелперов) и:

```bash
sudo bash install-agent.sh --key-file hub_ed25519.pub --hub-ip <IP_хаба>
```

Скрипт на целевом сервере (нужны `python3`, `sudo` и `setpriv` из util-linux):

1. ставит `/usr/local/sbin/vpsbot-query` (read-only коллектор) и
   `/usr/local/sbin/vpsbot-ssh-wrapper` (оба root-owned);
2. создаёт system-пользователя **vpsbot** без пароля, чей login shell = wrapper
   (даже при снятии ограничения в authorized_keys войти «в шелл» нельзя);
3. добавляет sudo-правило: только `NOPASSWD: /usr/local/sbin/vpsbot-query`;
4. ставит pub-ключ хаба в `/var/lib/vpsbot-agent/.ssh/authorized_keys` строкой вида

   ```
   command="/usr/local/sbin/vpsbot-ssh-wrapper",from="<IP хаба>",no-port-forwarding,no-x11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA… vpsbot-hub
   ```

   `from=` (опционально) запрещает ключ вне IP хаба; если IP хаба плавающий — уберите;
5. создаёт `/etc/vpsbot/config` — **отредактируйте его**: туда идут per-host настройки,
   прежде всего ваши сервисы:

   ```ini
   EXTRA_UNITS="tgshopbot.service tgsupportbot.service"
   ```

6. снимает integrity-базлайн (текущее состояние файлов = «хорошее»).

Удаление агента: `sudo bash install-agent.sh --uninstall`.

Проверка пути хаб → сервер (на хабе):

```bash
sudo -u vpsbot ssh -i /var/lib/vpsbot/keys/id_ed25519 \
  -o StrictHostKeyChecking=accept-new vpsbot@203.0.113.10 \
  sudo -n /usr/local/sbin/vpsbot-query health
```

Затем на хабе проверьте конфиг и запустите бота:

```bash
sudo vpsbot-check-config && sudo systemctl restart vpsbot
```

В Telegram придёт «Fleet bot online · N server(s): hub, web1, web2».
`vpsbot-check-config` только читает `cluster.conf` и печатает **все** найденные ошибки
с выходным кодом 1 — бот при этом не запускается. Ту же проверку бот выполняет и при
старте: невалидный конфиг (например, `cpu_alert = nan`) не даст ему запуститься даже
без ручного вызова.

## 3. Команды

| Команда | Что делает |
|---|---|
| `/fleet` | сводка всех серверов: cpu/ram/disk/uptime/apps/docker + активные алерты. Мгновенная (по кэшу, без SSH) |
| `/health` | без имени при нескольких серверах = то же, что `/fleet`; `/health web1` = полный отчёт по web1 |
| `/apps web1`, `/docker web2`, `/sites`, `/db`, `/top`, `/disk`, `/net`, `/security`, `/certs`, `/domains`, `/errors` | как в оригинале, но с именем сервера |
| `/logs web1 nginx 50` | логи: имена = pm2-приложения, `nginx`, `access`, `docker:<name>`, `ssh`, `system`, **имена из EXTRA_UNITS** (journal ваших ботов) |
| `/traffic web1 15` | nginx-трафик за 15 минут |
| `/graph cpu` | **все серверы на одном графике**, цвет = сервер (легенда в подписи); `/graph web1 cpu 24h` — один сервер |
| `/graph web1 app:mybot 6h` | память приложения; `site:host`, `db:name` — только с именем сервера |
| `/week` | недельная сводка по каждому серверу; `/week web1` — по одному |
| `/alerts [web1]` | активные алерты с `#id`, метками ack/snooze и кнопками действий |
| `/ack web1 <#id\|key>`, `/snooze web1 <#id\|key> [мин]` | принять алерт / заглушить на 1–1440 мин (по истечении — повтор, если всё ещё активен) |
| `/mute web1 [мин]`, `/unmute web1` | окно обслуживания: проверки и история идут, push молчит; `/unmute` возвращает дайджест активного |
| `/diag` | самопроверка бота: хеш `bot.py` из `SHA256SUMS`, хеш конфига, возраст `getUpdates`, heartbeat, роли, время опроса (poll/wait) и last OK по узлам, счётчики алертов, размер БД, uptime (только admins) |
| `/audit [N]` | последние N (до 100) действий пользователей с автором и обрезанными деталями из `history.db` (только admins) |
| `/note web1 <текст>`, `/note web1 --clear` | сохранить / удалить короткую заметку на хабе (только admins) |
| `/notes [web1]` | показать заметки с кнопками перехода к серверу |
| `/export [web1] [1h\|24h\|7d\|30d]` | CSV-документ истории метрик (до 10 000 строк) |
| `/backup web1`, `/help` | бэкапы (если настроены на сервере) и справка |

**Память бота.** `/note web1 "обслуживание в воскресенье"` хранится в `history.db` на хабе
(одна строка, до 240 символов, на сервер не отправляется). Заметка видна в `/fleet`,
`/health web1` и `/notes`, переживает рестарт и экранируется при выводе. Писать и удалять
заметки могут только admins; не кладите туда секреты. `/help` разбит на группы и скрывает
admin-команды от viewers; глобальное меню `/` в Telegram тоже показывает только команды,
доступные всем авторизованным пользователям.

**Кнопки под сообщениями** тоже «знают» свой сервер: у алерта от web1 кнопка
«📦 Apps» откроет приложения именно web1 (в callback-данных передаётся алиас).
Кнопка «📝 Notes» есть в `/fleet` и `/health`; если кнопок не хватает на все активные
алерты (лимит 16), `/alerts` явно называет число алертов с кнопками.

**Push-алерты** приходят с префиксом сервера: `[web1] 🔴 Service tgshopbot.service is failed`.
У каждого алерта есть кнопки **✅ Ack**, **⏰ 30m**, **⏰ 2h** (и команды `/ack`, `/snooze` с числовым `#id`).
Активные алерты хранятся в `history.db`: после рестарта бота они восстанавливаются молча и видны в `/alerts`,
а не засыпают чат повторными уведомлениями. `/mute web1 60` — окно обслуживания: проверки и история продолжаются,
push-сообщения нет; `/unmute web1` показывает, что осталось активным.

## 4. Мониторинг ваших Telegram-ботов (миграция tmux → systemd)

Оригинальный монитор видит только PM2/systemd/Docker — **tmux он не видит вообще**.
Переведите ботов на systemd и добавьте юниты в `EXTRA_UNITS` на каждом сервере.

Юнит на примере бота, запущенного под пользователем `deploy`:

```ini
# /etc/systemd/system/tgshopbot.service
[Unit]
Description=Telegram shop bot
After=network-online.target

[Service]
User=deploy
WorkingDirectory=/home/deploy/tgshopbot
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /home/deploy/tgshopbot/bot.py
Restart=always
RestartSec=5
# необязательно: не дать боту съесть сервер
#MemoryMax=400M

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now tgshopbot.service
```

Шпаргалка tmux → systemd:

| было | стало |
|---|---|
| `tmux new -s bot 'python bot.py'` | `systemctl start tgshopbot` |
| падение процесса = бот мёртв до ручного перезапуска | `Restart=always` поднимает сам через 5 сек |
| после ребута сервера — пусто | `systemctl enable` = автостарт |
| логи в tmux-скроллбаке | `journalctl -u tgshopbot -f` (и `/logs web1 tgshopbot.service`) |

Что монитор даёт после переезда:

- юнит стал не-active → алерт `[web1] 🔴 Service tgshopbot.service is failed`;
- **crash-loop**: юнит с `Restart=always` вечно «active», поэтому монитор следит за
  счётчиком `NRestarts` (`systemctl show`): ≥ `crash_loop` (по умолчанию 3) авторестартов
  за час → `[web1] 🔁 Crash loop: service tgshopbot.service restarted 5× in the last hour`,
  а одиночный авторестарт приходит отдельным уведомлением. Ручной `systemctl restart`
  (деплой) счётчик сбрасывает — ложных срабатываний нет;
- `/logs web1 tgshopbot.service` — последние строки из journal;
- память/утечки: у systemd-ботов память видна в `/top` и на графике роста диска/дампов;
  для PM2-приложений осталась старая детекция утечек.

Рекомендация в придачу: каждому боту — heartbeat-пинг на healthchecks.io
(«завис, но жив» ловится только так, любой монитор это пропускает).

## 5. Конфиг cluster.conf — справочник

`[bot]` — глобально; всё из списка ниже можно переопределить в `[server:имя]`.

| Ключ | По умолчанию | Смысл |
|---|---|---|
| `token`, `chat_id` | из `/etc/vpsbot/env` | токен бота и ID чата |
| `allowed_users` | — | для группового чата: ID пользователей, которым разрешены команды; в личке достаточно `chat_id` |
| `admins` / `viewers` | — | роли в группе: admins меняют алерты и смотрят `/audit`, `/diag`; viewers только читают. Владелец `chat_id` всегда admin. Без ролей весь `allowed_users` — admin |
| `heartbeat_url` | — | URL healthchecks.io для dead-man's switch хаба |
| `daily_hour` / `weekly_day` | 9 / 0 | час суточного отчёта / день недельного (0=Пн) |
| `cpu_alert` / `mem_alert` / `disk_alert` | 90/90/85 | пороги, % |
| `disk_full_days` | 7 | прогноз заполнения диска |
| `backup_max_age_h` | 26 | максимальный возраст бэкапа |
| `site_slow_ms` | 2000 | порог «медленный сайт» |
| `domain_days` | 30 | дней до истечения домена |
| `leak_mb` | 150 | порог утечки памяти (PM2) |
| `crash_loop` | 3 | рестартов за час = crash loop (PM2 и systemd) |
| `traffic_5xx_min` / `traffic_5xx_pct` | 20 / 10 | всплеск 5xx |
| `traffic_spike_x` / `traffic_min_rpm` | 10 / 100 | всплеск трафика |
| `ip_flood_rpm` | 200 | флуд с одного IP |
| `net_tx_mb` / `net_spike_x` | 50 / 10 | аномальный исходящий трафик |

`[ssh]` — defaults для подключений: `user` (vpsbot), `port` (22), `key`
(`/var/lib/vpsbot/keys/id_ed25519`), `helper` (`/usr/local/sbin/vpsbot-query`),
`timeout` (30 сек на вызов коллектора в цикле проверок).

`[server:имя]` — `type = local` (только для самого хаба) либо `host`; опционально
`user`, `port`, `key`, `helper`, `timeout` и любые пороги из `[bot]`.
Алиас: буквы/цифры/`-`/`_`, с буквы, до 16 символов. Первый сервер в файле —
сервер по умолчанию.

Перед правками и после: `sudo vpsbot-check-config` (read-only, показывает все ошибки сразу).

- `sudo systemctl reload vpsbot` (SIGHUP) применяет **без перезапуска потоков**: пороги,
  `allowed_users`, `admins`/`viewers`, `heartbeat_url` и состояние mute из `history.db`. Список серверов,
  токен и `chat_id` при изменении **отвергаются** — нужен `restart`.
- `sudo systemctl restart vpsbot` — для добавления/удаления `[server:*]` и смены токена.

Текущее состояние применяемых настроек и целостность установки показывает `/diag`.

История метрик хранится в `/var/lib/vpsbot/history.db` — общий SQLite, у каждой
строки колонка `node` (алиас сервера); старые таблицы однохостового vpsbot-tg
мигрируются автоматически (добавляется колонка, старые данные остаются).

### Масштабирование

Фоновые проверки всех узлов делят пул SSH-слотов `VPSBOT_SSH_SLOTS` (по умолчанию 6, диапазон 1–32;
задаётся в `/etc/vpsbot/env` или в юните). Интерактивные команды используют отдельный пул из 2 слотов,
поэтому `/health` не ждёт очереди из 50 мониторов. Старт и циклы проверок разнесены jitter-ом.
SSH-соединения переиспользуются через ControlMaster: сокеты лежат в `/var/lib/vpsbot/ssh` (0700,
владелец `vpsbot`), путь короче лимита OpenSSH в 104 байта; при слишком длинном пути reuse отключается.

**Частота опроса.** По умолчанию каждый сервер опрашивается раз в минуту. На слабом хосте
(1 vCPU) интервалы задаются в `/etc/vpsbot/config`: `CHECK_EVERY` (основной цикл),
`TRAFFIC_EVERY` (разбор nginx access-логов — самая тяжёлая часть проверки), `SITES_EVERY`,
`DOMAINS_EVERY`, `ANALYSIS_EVERY`. Готовый lite-профиль приведён в `config.example`.
Некорректные и выходящие за диапазон значения зажимаются, а не превращаются в busy loop.
Если `CHECK_EVERY` больше 240 секунд, увеличьте grace-период проверки healthchecks.io:
heartbeat отправляется раз за цикл проверки.

## 6. Модель безопасности

Принципы оригинала сохранены и распространены на SSH-слой:

- **hub key = одна команда.** Ключ зажат в authorized_keys (`command=`, `from=`,
  `no-pty`, no-forwarding) + login shell пользователя = wrapper + sudo только на
  read-only коллектор. Три независимых слоя, каждый из них в одиночку запирает ключ.
- **wrapper** проверяет, что прилетело ровно `sudo -n /usr/local/sbin/vpsbot-query
  <cmd> [args]`, команда из allowlist (кроме `baseline`), чарсет аргументов
  `[A-Za-z0-9_.:-]{1,64}`, ≤3 аргументов; передача только через `"$@"`, без shell.
- **коллектор** (как в оригинале): allowlist команд, валидация аргументов, no shell=True,
  секреты в выводе логов рeдактируются (REDACT), baseline сбрасывается только интерактивно
  админом, не ботом; пути PM2-логов принимаются только внутри home соответствующего
  пользователя, symlink наружу игнорируется.
- угон Telegram-аккаунта по-прежнему = чтение read-only данных серверов (трипвайр,
  не защита): в личке бот отвечает только владельцу chat_id; в группе дополнительно
  нужен `allowed_users` – одного совпадения chat_id недостаточно.
- посторонние не получают никакой реакции: нет ответа на сообщение и нет подтверждения
  callback'а. Если обращение пришло не из рабочего чата, в рабочий чат уходит одно
  обезличенное уведомление с `user_id`; попытка из самого рабочего чата остаётся
  полностью безмолвной и попадает только во внутренний лог.
- роли: `admins` (полный доступ) и `viewers` (только чтение); владелец chat_id — admin
  всегда. Без явных ролей старый `allowed_users` даёт полный доступ, чтобы не ломать
  существующие установки. В `/alerts` viewer не видит кнопок ack/snooze; push-алерт
  в группе — одно сообщение на всех, поэтому кнопки там остаются, но нажатие viewer'а
  отклоняется и попадает в журнал.
- аудит: каждая авторизованная команда/callback и отказ авторизованного пользователя
  (viewer → admin) пишутся в таблицу `audit` внутри `history.db` (владелец `vpsbot`,
  90 дней); неавторизованные попытки идут только во внутренний лог. `/audit` доступен только
  admins; детали и имена пользователей проходят через redaction похожих на секреты
  значений и HTML-escape, токены в журнал не пишутся.
- known_hosts хаба: `/var/lib/vpsbot/known_hosts`, режим `accept-new` (TOFU при первом
  подключении). Хотите строже — заранее добавьте ключи хостов:
  `sudo -u vpsbot ssh-keyscan -p 22 203.0.113.10 >> /var/lib/vpsbot/known_hosts`.
  После переустановки сервера: `sudo ssh-keygen -R <ip> -f /var/lib/vpsbot/known_hosts`,
  затем одно переподключение.
- ключ хаба лежит в `/var/lib/vpsbot/keys` (0700, vpsbot). При компрометации хаба
  злоумышленник получает максимум чтение метрик — и удаляется одной строкой на каждом
  сервере (или `--hub-ip`, чтобы ключ не работал с других машин).

## 7. Dead-man's switch (обязательно для хаба)

Хаб не может замониторить собственную смерть. `heartbeat_url` в `[bot]` +
healthchecks.io (period 1 min, grace 5 min): бот пингует его раз за цикл проверки
(по умолчанию — раз в минуту), пока жив сам цикл проверок; при остановке пингов
healthchecks пришлёт уведомление (Telegram/email). Если поднимаете `CHECK_EVERY`,
поднимите и grace-период. Плюс встроенный watchdog: если Telegram API недоступен
5 минут, процесс завершается и systemd его перезапускает.

## 8. Обновление, переезд с однохостовой версии, удаление

- **Обновление кода**: повторный запуск `install.sh` (хаб) / `install-agent.sh`
  (серверы) — конфиги, ключи и БД сохраняются. После обновления обязательно
  перезапустите `install-agent.sh` и на наблюдаемых серверах: в этой версии появилась
  команда коллектора `check-traffic`, и старый wrapper на агенте её отклонит —
  алерты трафика замолчат, остальные проверки продолжат работать.
- **Переезд с vpsbot-tg**: установите хаб по этой инструкции; если на этом же сервере
  работал оригинальный vpsbot-tg — просто оставьте старую `/etc/vpsbot/config` (её
  читает коллектор) и старый `/etc/vpsbot/env`; `history.db` подхватится с миграцией.
- **Удаление хаба**: `sudo bash install.sh --uninstall` (конфиги, ключ и пользователя
  `vpsbot` не трогает, чтобы после переустановки state-файлы остались его владельцем;
  на monitored-серверах уберите агента и строку ключа). На хосте, где есть и хаб, и
  агент, сначала удаляйте хаб: `install-agent.sh --uninstall` откажется, чтобы не
  сломать `vpsbot.service`.

### Параллельная тестовая установка (`--instance`)

Если на том же хосте уже стоит другой `vpsbot` (например, апстрим), этот форк можно
поставить рядом с суффиксом — пути, пользователь, sudo-правила и юнит будут отдельными:

```bash
sudo bash install.sh --instance test     # /opt/vpsbot-test, /etc/vpsbot-test, vpsbot-test.service
sudo vpsbot-setup-test                   # токен → /etc/vpsbot-test/env
sudo vpsbot-check-config-test && sudo systemctl status vpsbot-test
```

Наблюдаемые серверы получают агентскую часть с тем же именем:

```bash
sudo bash install-agent.sh --instance test \
  --key-file /var/lib/vpsbot-test/keys/id_ed25519.pub --hub-ip <IP хаба>
```

Пользователь экземпляра — `vpsbot-test`; подсказка после установки агента уже содержит
`user = vpsbot-test` для `cluster.conf`. `--uninstall --instance test` удаляет только этот
экземпляр и не касается установки по умолчанию. Допустимые имена: `[a-z][a-z0-9-]{0,15}`,
имя `agent` зарезервировано. Экземплярам нужны **разные токены Telegram**.

## 9. Troubleshooting

| Симптом | Причина / что делать |
|---|---|
| `[web1] 🔌 unreachable — Permission denied (publickey)` | pub-ключ хаба не установлен или не тот пользователь. Проверьте строку в `/var/lib/vpsbot-agent/.ssh/authorized_keys` и `user = vpsbot` в cluster.conf |
| `… REMOTE HOST IDENTIFICATION HAS CHANGED` | сервер переустановлен: `ssh-keygen -R` и заново accept-new (см. §6) |
| `… sudo: no tty present / a password is required` | нет sudo-правила: переустановите агента, проверьте `/etc/sudoers.d/vpsbot-agent` |
| Сервер в `/fleet` постоянно «no data yet» | hub не может достучаться: выполните тестовую ssh-команду из §2 — она покажет точную ошибку |
| `cluster.conf: no [server:*] sections` | в конфиге нет ни одной секции сервера; `sudo vpsbot-check-config` покажет все ошибки сразу |
| `/diag` пишет `code: MISMATCH` | установленный `bot.py` отличается от `SHA256SUMS` — переустановитесь из доверенного релиза |
| `reload refused: server list changed` | добавили/убрали `[server:*]` (или сменили токен) — `sudo systemctl restart vpsbot` |
| Бот молчит, `journalctl -u vpsbot` чист | нет токена: `sudo vpsbot-setup` или `token =` в cluster.conf |
| Дубли алертов одного сервера | тот же сервер добавлен дважды с разными алиасами или остался старый однохостовой бот |

## 10. Отличия от апстрима (кратко)

- `bot.py`: секционный конфиг с списком серверов; транспорт local/SSH; Monitor per-node
  в отдельных потоках; колонка `node` в 5 таблицах истории (+автомиграция); команды с
  аргументом-сервером; `/fleet`; fleet-режим `/graph` (до 8 серий); префиксы `[alias]`;
  алерт «unreachable» при недоступности SSH; crash-loop systemd по `NRestarts`;
  weekly/daily отчёты с разбивкой по серверам; callback-данные вида `<alias>|<cmd>`.
- `vpsbot-query`: `units()` возвращает `{unit: {st, rs}}` (NRestarts); журнал юнитов
  из `EXTRA_UNITS` в `/logs`; остальное без изменений.
- Новые файлы: `vpsbot-ssh-wrapper`, `install-agent.sh`, `cluster.conf.example`.
- Апгрейд однохостового `history.db` — автоматически, без потери данных.
