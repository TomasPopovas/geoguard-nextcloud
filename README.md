<div align="center">

<img src="docs/geoguard-icon.svg" width="112" alt="GeoGuard icon">

# GeoGuard

**Decide which countries your Nextcloud opens from**

![Version 0.3.0](https://img.shields.io/badge/version-0.3.0-2ea44f)
![Nextcloud 33–35](https://img.shields.io/badge/Nextcloud-33%E2%80%9335-0082c9)
![PHP 8.2+](https://img.shields.io/badge/PHP-8.2%2B-777bb4)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)

[English](#english) · [Deutsch](#deutsch) · [Русский](#русский)

<br>

<img src="docs/screenshots/overview.png" width="400" alt="Overview">&nbsp;
<img src="docs/screenshots/journal.png" width="400" alt="Journal">

</div>

---

## English

GeoGuard is a Nextcloud app that controls access by country. It covers the web interface, sync clients, public share links, the API and the admin area, and it is configured on its own page in the administration settings.

### Why GeoGuard exists, and how it's made

I look after several Nextcloud servers and wanted to decide which countries they open from, public share links included, and to see who would be affected before anything is closed.

GeoGuard was made together with Claude, an AI assistant by Anthropic. The idea, the design decisions, testing on a live server and maintenance are mine; Claude wrote the code, the automated checks and the translations. The full source code is open, so you can check exactly what it does.

This is an early version, so start in observe mode.

### What has been checked

On my production server (Nextcloud 35.0.4, users from Active Directory) in blocking mode:

- a visitor from another country is blocked and gets a page with a code; the administrator finds the record in the journal by this code
- public share links, the Nextcloud mobile app and Orbit are blocked in the same way
- an open session is closed when the country changes
- without the VPN everything opens as usual; sign-in with an LDAP password and 2FA works
- a login as "root" bans the address at once, the ban list shows the address and the reason, and the unban button works
- the IP databases update with the button

The automated scenarios were run on clean installs of Nextcloud 33, 34 and 35.

### Features

- **Countries** — allow only the selected ones, or block only the selected ones. Each access point (web, clients and WebDAV, public links, API, admin area) can follow the country list or accept trusted networks only.
- **Observe mode** — everyone gets in, and the journal shows recommendations on whom to block.
- **Exceptions** — trusted networks; a person or a group can be let in from a given country until a given date.
- **Several IP databases** — DB-IP Lite, the regional registries (RIPE NCC and others), Russian GeoIP (CMU SSOP, from a file) or your own MMDB/CSV. Use one or several, and choose what happens when they disagree.
- **Password guessing** — automatic bans, trap logins.
- **Accounts** — alerts about a new country and impossible travel, sessions tied to a country, working hours for groups.
- **Tor, hosting and VPN lists** — optional.
- **Journal** — filters, CSV download, a code on the blocked page that finds the record.
- **For the rest of your infrastructure** — syslog to a SIEM (CEF or JSON), rules for nginx, nftables and fail2ban, a weekly summary by email.
- **Languages** — English, German, French, Spanish, Portuguese, Simplified Chinese, Japanese, Korean, Hindi and Russian. The translations are machine-made; corrections are welcome.

### Screenshots

Demo data; the addresses are reserved for documentation.

<p>
<img src="docs/screenshots/rules.png" width="400" alt="Rules">&nbsp;
<img src="docs/screenshots/protection.png" width="400" alt="Protection">
</p>
<p>
<img src="docs/screenshots/blocked.png" width="600" alt="Page for a blocked visitor">
</p>

### Requirements

- Nextcloud **33, 34 or 35**, PHP 8.2 or newer (64-bit)
- `trusted_proxies` set correctly if Nextcloud is behind a reverse proxy; otherwise every visitor has the proxy's address
- Working cron, for database updates
- Outgoing access to `download.db-ip.com`, `ftp.ripe.net` and GitHub, or databases uploaded as files

### Install

Run on the Nextcloud server; replace `/var/www/nextcloud` with your Nextcloud directory and `www-data` with the web-server user.

```bash
cd /var/www/nextcloud
curl -fL -o /tmp/geoguard.tar.gz \
  https://github.com/TomasPopovas/geoguard-nextcloud/archive/refs/heads/main.tar.gz
sudo mkdir apps/geoguard        # or custom_apps, if you use it
sudo tar -xzf /tmp/geoguard.tar.gz -C apps/geoguard --strip-components=1
sudo chown -R www-data:www-data apps/geoguard
sudo -u www-data php occ app:enable geoguard
```

The app is off after installation. Then, in *Administration settings → GeoGuard*:

1. **IP databases** — tick the databases you want and update them.
2. **Rules** — choose the countries. Add your office, your VPN and the external addresses of your own servers (OnlyOffice, Talk) to the trusted networks.
3. Turn on **Observe** and read the journal for a few days.
4. Turn on **Block**.

Rollback:

```bash
sudo -u www-data php occ app:disable geoguard
sudo rm -rf /var/www/nextcloud/apps/geoguard
```

The settings and the journal stay in the database.

### Update

Download the new archive as in the installation, then:

```bash
cd /var/www/nextcloud
sudo mv apps/geoguard /root/geoguard-old        # kept for rollback; outside apps
sudo mkdir apps/geoguard
sudo tar -xzf /tmp/geoguard.tar.gz -C apps/geoguard --strip-components=1
sudo chown -R www-data:www-data apps/geoguard
sudo -u www-data php occ app:disable geoguard
sudo -u www-data php occ app:enable geoguard
sudo systemctl reload php8.4-fpm                # use your PHP version
```

To go back, put the old folder in place again and repeat `app:disable` and `app:enable`. Do not use `occ upgrade` for this — it also updates other apps from the store.

### If you lock yourself out

```bash
sudo -u www-data php occ geoguard:mode off
sudo -u www-data php occ geoguard:unban 203.0.113.5
```

### Commands

| Command | What it does |
|---|---|
| `geoguard:mode [off\|observe\|block]` | show or change the mode |
| `geoguard:check IP` | what the databases and rules say about an address |
| `geoguard:update [dbip\|rir\|tor\|hosting\|custom]` | update a database |
| `geoguard:import cmu\|custom\|dbip FILE` | load a database from an MMDB, CSV, gz or zip file |
| `geoguard:unban IP` | lift an automatic ban |
| `geoguard:export nginx\|nftables\|fail2ban` | print rules; how to install and undo them is written inside |
| `geoguard:forget USER` | forget where a person worked from before |

### Limits

- Requests that do not go through Nextcloud's PHP are not checked: static files, `status.php`, notify_push, the Talk signaling server, OnlyOffice.
- A VPN or proxy in an allowed country gets past any country list. Country blocking reduces noise and risk; it does not replace strong passwords and 2FA.
- If no database is loaded or the app hits an error, the request is let through and the error goes to the Nextcloud log.
- Not tested yet: a real SIEM, syslog over TLS, a real CMU SSOP file.

### Security and privacy

- Addresses are looked up in local files. Visitor addresses are not sent to any lookup service; they leave the server only in alert emails or if you turn on SIEM export.
- No analytics. The app connects out only to download databases and lists, and to your SIEM.
- The journal holds IP addresses and account names. The retention period is a setting (180 days by default).

### Data sources

- [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0; fallback copy from [ip-location-db](https://github.com/sapics/ip-location-db)
- Regional registry statistics from `ftp.ripe.net`
- Hosting and VPN networks: [X4BNet/lists_vpn](https://github.com/X4BNet/lists_vpn), with data from IPLocate.io
- Tor exit nodes: [Tor Project](https://check.torproject.org)
- City coordinates for impossible travel: [GeoNames](https://www.geonames.org), CC BY 4.0

### License

GeoGuard is free software under the [GNU Affero General Public License v3.0](LICENSE) or later — the same licence as Nextcloud.

---

## Deutsch

GeoGuard ist eine Nextcloud-App, die den Zugriff nach Ländern steuert. Sie gilt für die Weboberfläche, Sync-Clients, öffentliche Freigabelinks, die API und den Administrationsbereich und wird auf einer eigenen Seite in den Administrationseinstellungen eingerichtet.

### Warum es GeoGuard gibt und wie es entsteht

Ich betreue mehrere Nextcloud-Server und wollte festlegen, aus welchen Ländern sie erreichbar sind, öffentliche Links eingeschlossen, und vorher sehen, wen eine Sperre treffen würde.

GeoGuard ist zusammen mit Claude entstanden, einem KI-Assistenten von Anthropic. Die Idee, die Designentscheidungen, das Testen auf einem produktiven Server und die Pflege liegen bei mir; Claude hat den Code, die automatischen Prüfungen und die Übersetzungen geschrieben. Der vollständige Quellcode ist offen, sodass Sie genau prüfen können, was die App tut.

Dies ist eine frühe Version, beginnen Sie daher im Beobachtungsmodus.

### Was geprüft wurde

Auf meinem produktiven Server (Nextcloud 35.0.4, Benutzer aus Active Directory) im Sperrmodus:

- Besucher aus einem anderen Land werden gesperrt und sehen eine Seite mit einem Code; über diesen Code findet der Administrator den Eintrag im Protokoll
- öffentliche Links, die mobile Nextcloud-App und Orbit werden ebenso gesperrt
- eine offene Sitzung wird geschlossen, wenn sich das Land ändert
- ohne VPN öffnet sich alles wie gewohnt; die Anmeldung mit LDAP-Passwort und 2FA funktioniert
- eine Anmeldung als „root“ sperrt die Adresse sofort, die Sperrliste zeigt Adresse und Grund, und das Aufheben der Sperre funktioniert
- die IP-Datenbanken lassen sich per Schaltfläche aktualisieren

Die automatischen Szenarien liefen auf Neuinstallationen von Nextcloud 33, 34 und 35.

### Funktionen

- **Länder** — nur ausgewählte erlauben oder nur ausgewählte sperren. Für jeden Zugang (Web, Clients und WebDAV, öffentliche Links, API, Administration) gilt die Länderliste oder nur der Zugriff aus vertrauenswürdigen Netzen.
- **Beobachtungsmodus** — alle kommen hinein, das Protokoll zeigt Empfehlungen, wen Sie sperren sollten.
- **Ausnahmen** — vertrauenswürdige Netze; einzelne Personen oder Gruppen erhalten bis zu einem Datum Zugriff aus einem bestimmten Land.
- **Mehrere IP-Datenbanken** — DB-IP Lite, die regionalen Registrierungsstellen (RIPE NCC und andere), russisches GeoIP (CMU SSOP, als Datei) oder eine eigene MMDB/CSV. Eine oder mehrere sind nutzbar, und Sie bestimmen, was bei Widersprüchen gilt.
- **Erraten von Passwörtern** — automatische Sperren, Köder-Anmeldenamen.
- **Konten** — Meldungen bei neuem Land und unmöglicher Reise, an das Land gebundene Sitzungen, Arbeitszeiten für Gruppen.
- **Listen für Tor, Hosting und VPN** — optional.
- **Protokoll** — Filter, CSV-Download und ein Code auf der Sperrseite, über den sich der Eintrag finden lässt.
- **Für die übrige Infrastruktur** — Syslog an ein SIEM (CEF oder JSON), Regeln für nginx, nftables und fail2ban, wöchentliche Zusammenfassung per E-Mail.
- **Sprachen** — Englisch, Deutsch, Französisch, Spanisch, Portugiesisch, vereinfachtes Chinesisch, Japanisch, Koreanisch, Hindi und Russisch. Die Übersetzungen sind maschinell erstellt; Korrekturen sind willkommen.

[Screenshots](#screenshots)

### Voraussetzungen

- Nextcloud **33, 34 oder 35**, PHP 8.2 oder neuer (64 Bit)
- Korrekt gesetzte `trusted_proxies`, falls Nextcloud hinter einem Reverse-Proxy läuft; sonst haben alle Besucher die Adresse des Proxys
- Funktionierender Cron für die Aktualisierung der Datenbanken
- Ausgehender Zugriff auf `download.db-ip.com`, `ftp.ripe.net` und GitHub, oder als Datei hochgeladene Datenbanken

### Installation

Auf dem Nextcloud-Server ausführen; `/var/www/nextcloud` durch Ihr Nextcloud-Verzeichnis und `www-data` durch den Webserver-Benutzer ersetzen.

```bash
cd /var/www/nextcloud
curl -fL -o /tmp/geoguard.tar.gz \
  https://github.com/TomasPopovas/geoguard-nextcloud/archive/refs/heads/main.tar.gz
sudo mkdir apps/geoguard        # oder custom_apps, falls verwendet
sudo tar -xzf /tmp/geoguard.tar.gz -C apps/geoguard --strip-components=1
sudo chown -R www-data:www-data apps/geoguard
sudo -u www-data php occ app:enable geoguard
```

Nach der Installation ist die App ausgeschaltet. Danach unter *Administrationseinstellungen → GeoGuard*:

1. **IP-Datenbanken** — gewünschte Datenbanken ankreuzen und aktualisieren.
2. **Regeln** — Länder auswählen. Büro, VPN und die externen Adressen der eigenen Server (OnlyOffice, Talk) zu den vertrauenswürdigen Netzen hinzufügen.
3. **Beobachten** einschalten und einige Tage das Protokoll lesen.
4. **Sperren** einschalten.

Rückgängig machen:

```bash
sudo -u www-data php occ app:disable geoguard
sudo rm -rf /var/www/nextcloud/apps/geoguard
```

Einstellungen und Protokoll bleiben in der Datenbank.

### Aktualisieren

Neues Archiv wie bei der Installation herunterladen, dann:

```bash
cd /var/www/nextcloud
sudo mv apps/geoguard /root/geoguard-old        # für den Rückweg; außerhalb von apps
sudo mkdir apps/geoguard
sudo tar -xzf /tmp/geoguard.tar.gz -C apps/geoguard --strip-components=1
sudo chown -R www-data:www-data apps/geoguard
sudo -u www-data php occ app:disable geoguard
sudo -u www-data php occ app:enable geoguard
sudo systemctl reload php8.4-fpm                # Ihre PHP-Version
```

Zurück geht es, indem Sie den alten Ordner wieder einsetzen und `app:disable` und `app:enable` wiederholen. Bitte nicht `occ upgrade` verwenden — das aktualisiert auch andere Apps aus dem Store.

### Wenn Sie sich ausgesperrt haben

```bash
sudo -u www-data php occ geoguard:mode off
sudo -u www-data php occ geoguard:unban 203.0.113.5
```

### Befehle

| Befehl | Wirkung |
|---|---|
| `geoguard:mode [off\|observe\|block]` | Modus anzeigen oder ändern |
| `geoguard:check IP` | was Datenbanken und Regeln zu einer Adresse sagen |
| `geoguard:update [dbip\|rir\|tor\|hosting\|custom]` | Datenbank aktualisieren |
| `geoguard:import cmu\|custom\|dbip FILE` | Datenbank aus MMDB, CSV, gz oder zip laden |
| `geoguard:unban IP` | automatische Sperre aufheben |
| `geoguard:export nginx\|nftables\|fail2ban` | Regeln ausgeben; Einbau und Rückbau sind darin beschrieben |
| `geoguard:forget USER` | vergessen, von wo eine Person bisher gearbeitet hat |

### Grenzen

- Anfragen, die nicht durch das PHP von Nextcloud laufen, werden nicht geprüft: statische Dateien, `status.php`, notify_push, der Talk-Signaling-Server, OnlyOffice.
- Ein VPN oder Proxy in einem erlaubten Land umgeht jede Länderliste. Ländersperren verringern Störungen und Risiko, ersetzen aber keine starken Passwörter und keine 2FA.
- Ist keine Datenbank geladen oder tritt in der App ein Fehler auf, wird die Anfrage durchgelassen und der Fehler ins Nextcloud-Log geschrieben.
- Noch nicht getestet: ein echtes SIEM, Syslog über TLS, eine echte CMU-SSOP-Datei.

### Sicherheit und Datenschutz

- Adressen werden in lokalen Dateien nachgeschlagen. Besucheradressen gehen an keinen Abfragedienst; sie verlassen den Server nur in Warn-E-Mails oder wenn Sie den SIEM-Export einschalten.
- Keine Analyse. Die App verbindet sich nach außen nur, um Datenbanken und Listen zu laden, und mit Ihrem SIEM.
- Das Protokoll enthält IP-Adressen und Kontonamen. Die Aufbewahrungsdauer ist einstellbar (Standard: 180 Tage).

Datenquellen und ihre Lizenzen: [Data sources](#data-sources).

### Lizenz

GeoGuard ist freie Software unter der [GNU Affero General Public License v3.0](LICENSE) oder später — derselben Lizenz wie Nextcloud.

---

## Русский

GeoGuard — приложение для Nextcloud, которое ограничивает доступ по странам. Оно действует на веб-интерфейс, клиенты синхронизации, публичные ссылки, API и панель администратора, а настраивается на отдельной странице в параметрах администрирования.

### Зачем появился GeoGuard и как он сделан

Я администрирую несколько серверов Nextcloud и хотел сам решать, из каких стран они открываются, включая публичные ссылки, и заранее видеть, кого затронет блокировка.

GeoGuard сделан вместе с Claude, ИИ-ассистентом компании Anthropic. Идея, решения по устройству, проверка на рабочем сервере и сопровождение — мои; код, автоматические проверки и переводы написал Claude. Исходный код полностью открыт, так что можно проверить, что именно он делает.

Это ранняя версия, поэтому начинайте с режима наблюдения.

### Что проверено

На моём рабочем сервере (Nextcloud 35.0.4, пользователи из Active Directory) в режиме блокировки:

- посетитель из другой страны закрыт и видит страницу с кодом; по этому коду администратор находит запись в журнале
- публичные ссылки, мобильное приложение Nextcloud и Orbit закрываются так же
- открытая сессия закрывается при смене страны
- без VPN всё открывается как обычно; вход по паролю LDAP с 2FA работает
- вход под root сразу банит адрес, в списке видны адрес и причина, кнопка разбана работает
- базы IP обновляются кнопкой

Автоматические сценарии прогнаны на чистых установках Nextcloud 33, 34 и 35.

### Возможности

- **Страны** — разрешить только выбранные или закрыть только выбранные. Для каждой точки доступа (веб, клиенты и WebDAV, публичные ссылки, API, панель администратора) действует список стран или вход только из доверенных сетей.
- **Режим наблюдения** — пропускает всех, а в журнале показывает рекомендации, кого закрыть.
- **Исключения** — доверенные сети; сотруднику или группе можно открыть доступ из нужной страны до указанной даты.
- **Несколько баз IP** — DB-IP Lite, региональные регистратуры (RIPE NCC и другие), российский GeoIP (ЦМУ ССОП, из файла) или своя база MMDB/CSV. Можно использовать одну или несколько и выбрать, что делать, если они расходятся.
- **Подбор паролей** — автоблокировка адресов, логины-ловушки.
- **Учётные записи** — предупреждения о новой стране и невозможном перемещении, привязка сессии к стране, рабочие часы для групп.
- **Списки Tor, хостингов и VPN** — по желанию.
- **Журнал** — фильтры, выгрузка в CSV, код на странице отказа, по которому находится запись.
- **Для остальной инфраструктуры** — syslog в SIEM (CEF или JSON), правила для nginx, nftables и fail2ban, письмо с итогами недели.
- **Языки** — английский, немецкий, французский, испанский, португальский, упрощённый китайский, японский, корейский, хинди и русский. Переводы машинные, исправления приветствуются.

[Скриншоты](#screenshots)

### Требования

- Nextcloud **33, 34 или 35**, PHP 8.2 или новее (64-битный)
- Правильно заданные `trusted_proxies`, если Nextcloud стоит за обратным прокси; иначе у всех посетителей будет адрес прокси
- Работающий cron для обновления баз
- Исходящий доступ к `download.db-ip.com`, `ftp.ripe.net` и GitHub либо базы, загруженные файлом

### Установка

Выполняется на сервере Nextcloud; замените `/var/www/nextcloud` на каталог вашего Nextcloud, а `www-data` — на пользователя веб-сервера.

```bash
cd /var/www/nextcloud
curl -fL -o /tmp/geoguard.tar.gz \
  https://github.com/TomasPopovas/geoguard-nextcloud/archive/refs/heads/main.tar.gz
sudo mkdir apps/geoguard        # или custom_apps, если используется
sudo tar -xzf /tmp/geoguard.tar.gz -C apps/geoguard --strip-components=1
sudo chown -R www-data:www-data apps/geoguard
sudo -u www-data php occ app:enable geoguard
```

После установки приложение выключено. Дальше в разделе «Параметры администрирования → GeoGuard»:

1. **Базы IP** — отметьте нужные базы и обновите их.
2. **Правила** — выберите страны. Добавьте в доверенные сети офис, VPN и внешние адреса своих серверов (OnlyOffice, Talk).
3. Включите **«Наблюдение»** и несколько дней смотрите журнал.
4. Включите **«Блокировку»**.

Откат:

```bash
sudo -u www-data php occ app:disable geoguard
sudo rm -rf /var/www/nextcloud/apps/geoguard
```

Настройки и журнал остаются в базе данных.

### Обновление

Скачайте новый архив, как при установке, затем:

```bash
cd /var/www/nextcloud
sudo mv apps/geoguard /root/geoguard-old        # для отката; вне папки apps
sudo mkdir apps/geoguard
sudo tar -xzf /tmp/geoguard.tar.gz -C apps/geoguard --strip-components=1
sudo chown -R www-data:www-data apps/geoguard
sudo -u www-data php occ app:disable geoguard
sudo -u www-data php occ app:enable geoguard
sudo systemctl reload php8.4-fpm                # укажите свою версию PHP
```

Чтобы вернуться, поставьте на место старую папку и повторите `app:disable` и `app:enable`. Не используйте для этого `occ upgrade` — он заодно обновит другие приложения из магазина.

### Если потеряли доступ

```bash
sudo -u www-data php occ geoguard:mode off
sudo -u www-data php occ geoguard:unban 203.0.113.5
```

### Команды

| Команда | Что делает |
|---|---|
| `geoguard:mode [off\|observe\|block]` | показать или сменить режим |
| `geoguard:check IP` | что базы и правила говорят об адресе |
| `geoguard:update [dbip\|rir\|tor\|hosting\|custom]` | обновить базу |
| `geoguard:import cmu\|custom\|dbip FILE` | загрузить базу из файла MMDB, CSV, gz или zip |
| `geoguard:unban IP` | снять автоблокировку |
| `geoguard:export nginx\|nftables\|fail2ban` | вывести правила; установка и откат описаны внутри |
| `geoguard:forget USER` | забыть, откуда человек работал раньше |

### Ограничения

- Не проверяется то, что не проходит через PHP Nextcloud: статические файлы, `status.php`, notify_push, сервер сигнализации Talk, OnlyOffice.
- VPN или прокси в разрешённой стране обходит любой список стран. Блокировка по странам уменьшает шум и риск, но не заменяет стойкие пароли и 2FA.
- Если ни одна база не загружена или в приложении произошла ошибка, запрос пропускается, а ошибка пишется в журнал Nextcloud.
- Пока не проверено: реальная SIEM, syslog по TLS, настоящий файл ЦМУ ССОП.

### Безопасность и приватность

- Адреса ищутся в локальных файлах. Адреса посетителей не отправляются ни в какие сервисы проверки; сервер они покидают только в письмах с предупреждениями или если вы включили отправку в SIEM.
- Никакой аналитики. Приложение обращается наружу только за базами и списками и к вашей SIEM.
- Журнал хранит IP-адреса и имена учётных записей. Срок хранения задаётся в настройках (по умолчанию 180 дней).

Источники данных и их лицензии: [Data sources](#data-sources).

### Лицензия

GeoGuard — свободное ПО под лицензией [GNU Affero General Public License v3.0](LICENSE) или более поздней, той же, что у Nextcloud.
