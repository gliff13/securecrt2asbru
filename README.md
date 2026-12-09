[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/python-3.x-blue.svg)](https://www.python.org/downloads/)

# securecrt2asbru

Конвертер сессий SecureCRT (.ini) в конфиг Ásbrú Connection Manager 6.4.x (asbru.yml).

A converter that imports SecureCRT sessions into Ásbrú Connection Manager 6.4.x.

---

## Зачем это нужно

Ásbrú — отличный терминальный менеджер, но штатного импорта из SecureCRT у него нет, а в сети не найти рабочего решения. Этот скрипт проверен на реальной конфигурации: переносит папки как группы, подключения — как узлы с правильными хостами, портами, логинами и описаниями.

## Возможности

- **Протоколы:** SSH1, SSH2, Telnet, Telnet/SSL, SFTP, SCP, Serial
- **Папки SecureCRT → группы Ásbrú**, включая вложенные каталоги
- **Правильный порт:** берётся из ключа своего протокола (`[SSH1] Port`, `[SSH2] Port`, `[Telnet] Port`), а не из «унаследованного» `D:"Port"`, который SecureCRT не всегда синхронизирует при копировании сессий
- **Устойчивость к форматам:** UTF-16 (с BOM и без), hex-порты (`00000017` → `23`)
- **Сохраняет существующий конфиг:** новые узлы врезаются в `asbru.yml` текстом в стиле самого Ásbrú — остальное остаётся байт-в-байт
- **Описания сессий** (`Z:"Description"`) переносятся в `description`
- **Повторный запуск безопасен:** детерминированные UUID, существующие узлы обновляются, а не дублируются

## Ограничения (честно)

- **Пароли не переносятся:** в .ini SecureCRT они зашифрованы закрытым алгоритмом VanDyke. Ásbrú спросит пароль при первом подключении к узлу.
- **Telnet/SSL конвертируется как обычный Telnet** (отдельного метода в Ásbrú нет) — порт сохраняется.
- **SSH1-сессии конвертируются как SSH**, но современный OpenSSH-клиент протокол SSH1 не поддерживает — такой сервер лучше перевести на SSH2.

## Установка

```bash
# нужен только Python 3 и pyyaml
sudo apt install python3-yaml   # Ubuntu/Debian
```

## Использование

```bash
# 1. Закройте Ásbrú
# 2. Сделайте резервную копию конфига
cp ~/.config/asbru/asbru.yml ~/asbru.yml.manual-backup

# 3. Конвертация
python3 securecrt2asbru.py ~/.config/VanDyke/Config/Sessions -o asbru_merged.yml

# 4. Проверка тем же парсером, которым Ásbrú читает конфиг
perl -MYAML::XS -e 'YAML::XS::LoadFile("asbru_merged.yml"); print "OK\n"'

# 5. Если OK — установка и запуск
cp asbru_merged.yml ~/.config/asbru/asbru.yml
rm -f ~/.config/asbru/asbru.nfreeze
asbru-cm   # запускайте из терминала, чтобы видеть ошибки
```

## Почему это вообще работает: грабли, на которые наступили

- **Perl YAML строг к стилю записи.** Ásbrú читает конфиг Perl-модулем YAML, который падает на многострочных («сложенных») скалярах и на другом стиле кавычек. PyYAML пишет валидный YAML, но Ásbrú объявляет файл «повреждённым» и откатывается на бэкап. Поэтому v2 скрипта не перезаписывает файл, а врезает новые узлы текстом в стиле, который пишет сам Ásbrú.
- **`D:"Port"` — ненадёжный ключ.** SecureCRT хранит в нём порт шаблона, из которого скопировали сессию: SSH1-сессия с реальным портом 22 может показывать `D:"Port"` = 23. Настоящий порт — в ключе своего протокола.
- **`method` с большой буквы:** `SSH`, `Telnet`, `SFTP` — так пишет сам Ásbrú.
- **После замены конфига обязательно удалить `~/.config/asbru/asbru.nfreeze`**, иначе Ásbrú подхватит закэшированную старую версию.

## Безопасность

Скрипт читает только ваши .ini и ваш `asbru.yml`, ничего не отправляет по сети и не переносит пароли (они в закрытом формате VanDyke). Ásbrú после импорта спросит пароль при первом подключении.

## Лицензия

MIT

---

## Why this exists

Ásbrú is a great terminal manager, but it has no built-in SecureCRT import, and no working solution can be found online. This script has been tested against a real-world configuration: it migrates folders as groups and connections as nodes with the correct hosts, ports, usernames and descriptions.

## Features

- **Protocols:** SSH1, SSH2, Telnet, Telnet/SSL, SFTP, SCP, Serial
- **SecureCRT folders → Ásbrú groups**, including nested directories
- **Correct port:** taken from the protocol\'s own key (`[SSH1] Port`, `[SSH2] Port`, `[Telnet] Port`), not from the "inherited" `D:"Port"`, which SecureCRT does not always sync when sessions are copied
- **Format tolerance:** UTF-16 (with or without BOM), hex-encoded ports (`00000017` → `23`)
- **Preserves your existing config:** new nodes are spliced into `asbru.yml` as text in Ásbrú\'s own style — everything else remains byte-for-byte identical
- **Session descriptions** (`Z:"Description"`) are migrated into `description`
- **Re-running is safe:** deterministic UUIDs; existing nodes are updated rather than duplicated

## Limitations (honestly)

- **Passwords are not migrated:** in SecureCRT .ini files they are encrypted with VanDyke\'s proprietary algorithm. Ásbrú will prompt for the password on the first connection to each node.
- **Telnet/SSL is converted as plain Telnet** (Ásbrú has no separate method for it) — the port is preserved.
- **SSH1 sessions are converted as SSH**, but modern OpenSSH clients no longer support the SSH1 protocol — such servers are better moved to SSH2.

## Installation

```bash
# Only Python 3 and pyyaml are required
sudo apt install python3-yaml   # Ubuntu/Debian
```

## Usage

```bash
# 1. Close Ásbrú
# 2. Back up your config
cp ~/.config/asbru/asbru.yml ~/asbru.yml.manual-backup

# 3. Convert
python3 securecrt2asbru.py ~/.config/VanDyke/Config/Sessions -o asbru_merged.yml

# 4. Validate with the same parser Ásbrú uses to read the config
perl -MYAML::XS -e 'YAML::XS::LoadFile("asbru_merged.yml"); print "OK\n"'

# 5. If OK — install and run
cp asbru_merged.yml ~/.config/asbru/asbru.yml
rm -f ~/.config/asbru/asbru.nfreeze
asbru-cm   # run from a terminal so you can see any errors
```

## Why this works at all: the pitfalls we stumbled into

- **Perl YAML is strict about writing style.** Ásbrú reads its config with the Perl YAML module, which fails on multi-line ("folded") scalars and on a different quoting style. PyYAML produces valid YAML, but Ásbrú declares the file "corrupted" and rolls back to the backup. That is why v2 of the script does not overwrite the file — it splices the new nodes in as text in the very style Ásbrú itself writes.
- **`D:"Port"` is an unreliable key.** SecureCRT stores the port of the template session the node was copied from: an SSH1 session with an actual port of 22 may show `D:"Port"` = 23. The real port lives in the protocol\'s own key.
- **`method` is capitalized:** `SSH`, `Telnet`, `SFTP` — that is how Ásbrú itself writes it.
- **After replacing the config, always delete `~/.config/asbru/asbru.nfreeze`**, otherwise Ásbrú will pick up the stale cached version.

## Security

The script only reads your .ini files and your `asbru.yml`. It sends nothing over the network and does not migrate passwords (they are in VanDyke\'s proprietary format). After the import, Ásbrú will ask for the password on the first connection to each node.

## License

MIT
