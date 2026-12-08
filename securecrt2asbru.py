#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
securecrt2asbru.py — конвертер сессий SecureCRT (.ini) в конфиг
Asbru Connection Manager 6.4.x (asbru.yml).

Ключевые решения (выработаны и проверены на реальных конфигурациях):
  1. НЕ перезаписывает asbru.yml целиком: новые группы и подключения
     врезаются текстом в стиле самого Asbru (Perl YAML - строгий парсер:
     многострочные скаляры им не читаются, сенситивные поля он пишет
     в одинарных кавычках).
  2. method пишется с заглавной буквы: SSH, Telnet, SFTP (как в родных
     конфигах Asbru).
  3. Порт берётся из ключа СВОЕГО протокола ([SSH1] Port, [SSH2] Port,
     [Telnet] Port), а не из "унаследованного" D:"Port", который
     SecureCRT может не синхронизировать при копировании сессии.
  4. Файлы .ini читаются устойчиво к UTF-16 (с BOM и без BOM) и hex-портам.
  5. Пароли не переносятся (шифрование VanDyke) - Asbru спросит при
     первом подключении.
"""

import argparse
import configparser
import copy
import hashlib
import os
import re
import sys
import uuid

try:
    import yaml
except ImportError:
    print("Не установлен pyyaml. На Ubuntu/Debian: sudo apt install python3-yaml")
    sys.exit(1)

DEFAULT_CFG = os.path.expanduser("~/.config/asbru/asbru.yml")
ROOT = "__PAC__ROOT__"

METHOD_MAP = {
    "SSH2": "SSH", "SSH1": "SSH", "SSH": "SSH",
    "TELNET": "Telnet",
    "TELNET/SSL": "Telnet",   # отдельного метода Telnet/SSL в Asbru нет
    "SFTP": "SFTP", "SCP": "SFTP",
    "SERIAL": "Serial (remote-tty)",
}
DEFAULT_PORTS = {"SSH": 22, "Telnet": 23, "SFTP": 22, "Serial (remote-tty)": ""}
METHOD_OPTIONS = {"SSH": " -x", "Telnet": ' -e "^]"', "SFTP": "", "Serial (remote-tty)": ""}
PROTO_PORT_KEY = {
    "SSH1": "[SSH1] Port", "SSH2": "[SSH2] Port", "SSH": "[SSH2] Port",
    "Telnet": "[Telnet] Port", "Telnet/SSL": "[Telnet] Port",
    "Serial": "[Serial] Port", "SFTP": "[SSH2] Port",
}
LOG_PATTERN = "<UUID>_<NAME>_<DATE_Y><DATE_M><DATE_D>_<TIME_H><TIME_M><TIME_S>.txt"


# ----------------------------- чтение .ini -----------------------------------

def det_uuid(seed):
    return str(uuid.UUID(bytes=hashlib.sha256(seed.encode("utf-8")).digest()[:16]))


def read_text(path):
    with open(path, "rb") as f:
        raw = f.read()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    if raw and raw.count(b"\x00") > len(raw) // 4:
        best, best_score = None, -1
        for enc in ("utf-16-le", "utf-16-be"):
            try:
                t = raw.decode(enc)
            except UnicodeDecodeError:
                continue
            score = sum(1 for ch in t if 32 <= ord(ch) < 127)
            if score > best_score:
                best, best_score = t, score
        return best if best is not None else raw.decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace").replace("\ufeff", "")


def read_ini(path):
    text = read_text(path)
    cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
    out, seen_section = [], False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            seen_section = True
            out.append(line)
        elif s and "=" in s and not seen_section:
            out.append("[__GLOBAL__]")
            out.append(line)
            seen_section = True
        else:
            out.append(line)
    cp.read_string("\n".join(out))
    return cp


def ini_get(cp, key):
    variants = [key, 'S:"%s"' % key, 'D:"%s"' % key]
    for sec in cp.sections():
        for v in variants:
            if v in cp[sec]:
                val = cp[sec][v].strip()
                if val:
                    return val
    return ""


def ini_description(text):
    m = re.search(r'Z:"Description"=\w+\s*\n((?:[ \t].*\n?)+)', text)
    if not m:
        return ""
    return " ".join(ln.strip() for ln in m.group(1).splitlines() if ln.strip())


def parse_session(path, rel):
    cp = read_ini(path)
    text = read_text(path)
    hostname = ini_get(cp, "Hostname")
    if not hostname:
        base = os.path.basename(path)
        if base == "__FolderData__.ini":
            return None, "метаданные папки (__FolderData__) - это норма, пропускаем"
        return None, 'нет S:"Hostname" (шаблон/Local Shell/Serial) - это норма, пропускаем'
    proto = ini_get(cp, "Protocol Name").strip()
    method = METHOD_MAP.get(proto.upper())
    if method is None:
        return None, 'неизвестный протокол "%s" - сообщите автору' % proto
    port = ""
    for k in (PROTO_PORT_KEY.get(proto), "Port"):
        v = ini_get(cp, k) if k else ""
        if v:
            try:
                port = int(v, 16)
                break
            except ValueError:
                try:
                    port = int(v)
                    break
                except ValueError:
                    pass
    if port == "" or port is None:
        port = DEFAULT_PORTS.get(method, "")
    return ({
        "uuid": det_uuid("asbru-sess:" + rel),
        "name": os.path.splitext(os.path.basename(path))[0],
        "ip": hostname, "port": port, "user": ini_get(cp, "Username"),
        "method": method, "proto": proto, "description": ini_description(text),
        "rel": rel,
    }), None


def find_sessions(base):
    sessions, dirs = [], []
    if os.path.isfile(base):
        s, warn = parse_session(base, os.path.splitext(os.path.basename(base))[0])
        if s:
            sessions.append((s["name"], s, None))
        elif warn:
            print("Пропущен файл %s: %s" % (base, warn))
        return sessions, []
    skips_header_done = False
    for root, dnames, fnames in os.walk(base):
        dnames.sort()
        fnames.sort()
        rel_root = os.path.relpath(root, base)
        if rel_root != ".":
            dirs.append(rel_root.replace(os.sep, "/"))
        for fn in fnames:
            if fn.lower().endswith(".ini"):
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, base).replace(os.sep, "/")[:-4]
                s, warn = parse_session(full, rel)
                if s:
                    sessions.append((rel, s, None))
                else:
                    if not skips_header_done:
                        skips_header_done = True
                        print("Пропущено файлов: см. список ниже")
                    print("  - %s -- %s" % (rel, warn))
    return sessions, dirs


# ------------------------- Perl-совместимый эмиттер ---------------------------

PLAIN_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_ .\-]*$")


def q(s):
    return "'" + str(s).replace("'", "''") + "'"


def key_repr(k):
    k = str(k)
    return k if PLAIN_KEY_RE.match(k) and not k.endswith(" ") else q(k)


def scalar_repr(v):
    if v is None:
        return "''"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, (int, float)):
        return str(v)
    return q(str(v))


def emit_map(d, indent):
    lines = []
    for k in sorted(d, key=lambda s: str(s)):
        kr = key_repr(k)
        v = d[k]
        if isinstance(v, dict):
            if not v:
                lines.append(" " * indent + kr + ": {}")
            else:
                lines.append(" " * indent + kr + ":")
                lines += emit_map(v, indent + 2)
        elif isinstance(v, list):
            if not v:
                lines.append(" " * indent + kr + ": []")
            else:
                lines.append(" " * indent + kr + ":")
                for item in v:
                    if isinstance(item, (dict, list)):
                        raise SystemExit("вложенные структуры в списках не поддерживаются: сообщите автору")
                    lines.append(" " * (indent + 2) + "- " + scalar_repr(item))
        else:
            lines.append(" " * indent + kr + ": " + scalar_repr(v))
    return lines


def node_text(uuid_key, node):
    return ["  " + key_repr(uuid_key) + ":"] + emit_map(node, 4)


# --------------------------- операции над текстом -----------------------------

def find_block(lines, uuid_key):
    header = "  " + uuid_key + ":"
    start = None
    for i, ln in enumerate(lines):
        if ln.rstrip() == header:
            start = i
            break
    if start is None:
        return None
    end = len(lines)
    for j in range(start + 1, len(lines)):
        ln = lines[j]
        if re.match(r"^\S", ln) or re.match(r"^  \S", ln):
            end = j
            break
    return start, end


def replace_block(lines, uuid_key, new_text):
    span = find_block(lines, uuid_key)
    if span is None:
        return False
    start, end = span
    lines[start:end] = new_text
    return True


def insert_block(lines, new_text):
    for i, ln in enumerate(lines):
        if re.match(r"^tmp:", ln):
            lines[i:i] = new_text
            return True
    lines.extend(new_text)
    return True


def add_children(lines, uuid_key, new_uuids):
    """Добавляет строки '      uuid: 1' в блок children узла uuid_key."""
    span = find_block(lines, uuid_key)
    if span is None or not new_uuids:
        return 0
    start, end = span
    for i in range(start, end):
        if lines[i].strip() == "children:":
            j = i + 1
            while j < end and re.match(r"^      \S", lines[j]):
                j += 1
            added = 0
            for u in new_uuids:
                if not any(l.strip() == u + ": 1" for l in lines[i + 1:j]):
                    lines.insert(j, "      " + u + ": 1")
                    j += 1
                    added += 1
            return added
        if lines[i].strip().startswith("children: {"):
            lines[i:i + 1] = ["    children:"] + ["      " + u + ": 1" for u in new_uuids]
            return len(new_uuids)
    return 0


# ------------------------------ сборка узлов ----------------------------------

def build_group(name, parent, children):
    return {
        "_is_group": 1, "_protected": 0,
        "children": {u: 1 for u in children},
        "description": "Connection group '%s'" % name,
        "name": name, "parent": parent, "screenshots": [],
    }


def build_conn(shell, s, parent_uuid, parent_name):
    node = copy.deepcopy(shell)
    node["_is_group"] = 0
    node["_protected"] = 0
    node["auth type"] = "userpass"
    node["name"] = s["name"]
    node["ip"] = s["ip"]
    node["port"] = s["port"]
    node["user"] = s["user"]
    node["method"] = s["method"]
    node["parent"] = parent_uuid
    title = ("%s - %s" % (s["name"], parent_name)) if parent_name else s["name"]
    node["title"] = title
    node["KPX title regexp"] = ".*%s.*" % title
    desc = "Connection with '%s'" % s["name"]
    if s["description"]:
        desc += " - %s" % s["description"]   # одна строка, без переносов!
    node["description"] = desc
    node["options"] = METHOD_OPTIONS.get(s["method"], "")
    node["connection options"] = {"randomSocksTunnel": ""} if s["method"] == "SSH" else {}
    node["autoreconnect"] = ""
    node["autossh"] = ""
    node["save session logs"] = ""
    node["startup launch"] = ""
    node["startup script"] = ""
    node["remove control chars"] = ""
    node["quote command"] = ""
    node["quotepost command"] = ""
    node["send string active"] = ""
    node["send string only when idle"] = ""
    node["use personal settings"] = ""
    node["use tab back color"] = ""
    node["use sudo"] = ""
    node["use postpend command"] = ""
    node["use prepend command"] = ""
    for k, dflt in (("jump ip", ""), ("jump key", ""), ("jump pass", ""),
                    ("jump port", 22), ("jump user", ""),
                    ("pseudo jump", ""), ("log timestamp", "")):
        node.setdefault(k, dflt)
    node["pass"] = ""       # пароли не переносим: Asbru спросит при первом подключении
    node["passphrase"] = ""
    if str(node.get("session log pattern", "")).startswith("PACShell_"):
        node["session log pattern"] = LOG_PATTERN
    return node


# ------------------------------ main ------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="SecureCRT -> Asbru Connection Manager 6.4.x")
    ap.add_argument("source", help="каталог Sessions или отдельный .ini")
    ap.add_argument("-o", "--output", default="asbru_merged.yml",
                    help="выходной YAML (по умолчанию asbru_merged.yml)")
    ap.add_argument("-c", "--config", default=DEFAULT_CFG,
                    help="ваш текущий asbru.yml (по умолчанию ~/.config/asbru/asbru.yml)")
    args = ap.parse_args()

    if not os.path.exists(args.config):
        print("Не найден конфиг Asbru:", args.config)
        print("Сначала запустите Asbru один раз, чтобы он создал asbru.yml.")
        sys.exit(1)

    with open(args.config, encoding="utf-8") as f:
        text = f.read()
    cfg = yaml.safe_load(text)
    env = cfg.get("environments", {})
    shell = env.get("__PAC_SHELL__")
    if shell is None:
        print("В конфиге нет узла __PAC_SHELL__ - не из чего взять шаблон полей.")
        sys.exit(1)

    sessions, dirs = find_sessions(args.source)
    if not sessions and not dirs:
        print("Не найдено ни одной сессии и ни одной папки в:", args.source)
        sys.exit(1)

    lines = text.splitlines()
    added, updated = 0, 0

    # --- группы ---
    group_uuid = {d: det_uuid("asbru-grp:" + d) for d in dirs}
    children_of = {d: set() for d in dirs}
    root_children = set()
    for rel, s, _w in sessions:
        p = os.path.dirname(rel)
        if p:
            children_of[p].add(s["uuid"])
        else:
            root_children.add(s["uuid"])
    for d in dirs:
        if "/" in d:
            children_of[d.rsplit("/", 1)[0]].add(group_uuid[d])
        else:
            root_children.add(group_uuid[d])

    for d in sorted(dirs):
        guid = group_uuid[d]
        parent = ROOT if "/" not in d else group_uuid[d.rsplit("/", 1)[0]]
        name = d.rsplit("/", 1)[-1]
        node = build_group(name, parent, sorted(children_of[d]))
        if guid in env:
            old = env[guid]
            if isinstance(old, dict) and old.get("_is_group") == 1:
                for u in (old.get("children") or {}):
                    node["children"][u] = 1
                if replace_block(lines, guid, node_text(guid, node)):
                    updated += 1
                    env[guid] = node
                    continue
        if insert_block(lines, node_text(guid, node)):
            added += 1
            env[guid] = node

    # --- корневые дети (в __PAC__ROOT__ только добавляем строки) ---
    if add_children(lines, ROOT, sorted(root_children)):
        for u in root_children:
            env.setdefault(ROOT, {}).setdefault("children", {})[u] = 1

    # --- подключения ---
    for rel, s, _w in sessions:
        p = os.path.dirname(rel)
        parent_uuid = group_uuid[p] if p else ROOT
        parent_name = p.rsplit("/", 1)[-1] if p else ""
        node = build_conn(shell, s, parent_uuid, parent_name)
        if s["uuid"] in env:
            if replace_block(lines, s["uuid"], node_text(s["uuid"], node)):
                updated += 1
                env[s["uuid"]] = node
                continue
        if insert_block(lines, node_text(s["uuid"], node)):
            added += 1
            env[s["uuid"]] = node

    out = "\n".join(lines) + "\n"
    yaml.safe_load(out)  # контроль: результат остаётся валидным YAML
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(out)

    print()
    print("Папок SecureCRT:  ", len(dirs))
    print("Сессий найдено:   ", len(sessions))
    print("Добавлено новых:  ", added)
    if updated:
        print("Пересобрано:      ", updated)
    for rel, s, _w in sessions:
        prefix = s["user"] + "@" if s["user"] else ""
        proto_note = " [%s]" % s["proto"] if s["proto"] not in ("SSH1", "SSH2", "Telnet") else ""
        print("  *", rel, "->", s["method"], prefix + s["ip"], s["port"], proto_note)
    print()
    print("Результат сохранён в:", args.output)
    print()
    print("Проверьте файл тем же парсером, что использует Asbru:")
    print('  perl -MYAML -e \'YAML::LoadFile("%s"); print "OK\\n"\'' % args.output)
    print()
    print("Если OK, то:")
    print("  cp %s %s" % (args.output, args.config))
    print("  rm -f ~/.config/asbru/asbru.nfreeze")
    print("  asbru-cm   # запускайте из терминала, чтобы видеть ошибки")


if __name__ == "__main__":
    main()
