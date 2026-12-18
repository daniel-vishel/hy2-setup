#!/usr/bin/python3 -I
"""Install and manage a personal Hysteria 2 server on Ubuntu 24.04."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import quote, urlencode

if os.name == "posix":
    import pwd

VERSION = "2.14.1"
DIGEST = {
    "x86_64": ("amd64", "365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115"),
    "aarch64": ("arm64", "01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18"),
}
CFG = Path("/etc/hysteria/config.yaml")
BIN = Path("/usr/local/bin/hysteria")
UNIT = Path("/etc/systemd/system/hysteria-server.service")
TOOL = Path("/usr/local/sbin/hy2-setup")
OWNER = "hy2-server"
STAMP = "# Managed by hy2-setup v1"
DROP = Path("/etc/ssh/sshd_config.d/00-hy2-local.conf")
STATE = Path("/run/hy2-ssh-confirm")
TIMER = "hy2-ssh-rollback"
UNIT_TEXT = STAMP + """
[Unit]
Description=Hysteria 2 server
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=600
StartLimitBurst=3

[Service]
User=hy2-server
Group=hy2-server
StateDirectory=hy2-server
StateDirectoryMode=0700
WorkingDirectory=/var/lib/hy2-server
ExecStart=/usr/local/bin/hysteria server --config /etc/hysteria/config.yaml
Restart=on-failure
RestartSec=20
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"""
SSH_TEXT = STAMP + """
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
"""


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def run(*cmd, capture=False, check=True):
    return sp.run(list(map(str, cmd)), text=True, check=check,
                  stdout=sp.PIPE if capture else None,
                  stderr=sp.PIPE if capture else None)


def out(*cmd):
    return run(*cmd, capture=True).stdout.strip()


def active(name):
    return run("systemctl", "is-active", "--quiet", name, check=False).returncode == 0


def create(path, data, mode, gid=0):
    """Write a complete file without replacing an existing path."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            if os.geteuid() == 0:
                os.fchown(f.fileno(), 0, gid)
            os.fchmod(f.fileno(), mode)
            os.link(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def valid_domain(value):
    name = value.rstrip(".").lower().encode("idna").decode("ascii")
    parts = name.split(".")
    require(len(name) <= 253 and len(parts) >= 2 and not parts[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                    for s in parts), "Нужен домен без схемы, пути и порта.")
    return name


def make_config(domain, email, port, passwords=None):
    auth, obfs = passwords or (secrets.token_hex(32), secrets.token_hex(24))
    return {"listen": f":{port}",
            "acme": {"domains": [domain], "email": email, "ca": "letsencrypt",
                     "type": "http", "dir": "/var/lib/hy2-server/acme"},
            "auth": {"type": "password", "password": auth},
            "obfs": {"type": "salamander", "salamander": {"password": obfs}}}


def passwords(c):
    try:
        supported = c["auth"]["type"] == "password" and c["obfs"]["type"] == "salamander"
        pair = c["auth"]["password"], c["obfs"]["salamander"]["password"]
        require(supported and all(isinstance(s, str) and s for s in pair),
                "Ожидаются password и salamander с непустыми паролями.")
        return pair
    except (KeyError, TypeError):
        raise SystemExit("Проверьте auth и obfs в конфигурации.") from None


def uri(c, label):
    auth, obfs = passwords(c)
    try:
        host = valid_domain(c["acme"]["domains"][0])
        port = int(c.get("listen", ":443").rsplit(":", 1)[-1])
        require(1 <= port <= 65535, "Неверный порт.")
    except (KeyError, TypeError, IndexError, AttributeError, ValueError):
        raise SystemExit("Нужны acme.domains и корректный listen.") from None
    query = urlencode({"sni": host, "obfs": "salamander", "obfs-password": obfs},
                      quote_via=quote)
    return f"hysteria2://{quote(auth, safe='')}@{host}:{port}/?{query}#{quote(label, safe='')}"


def yaml_module():
    try:
        import yaml
        return yaml
    except ImportError:
        raise SystemExit("Установите sudo apt install python3-yaml") from None


def load_config(path):
    yaml = yaml_module()
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        raise SystemExit("Ошибка YAML. Содержимое с секретами скрыто.") from None


def dns_check(domain):
    local = {ipaddress.ip_interface(a["local"]).ip for dev in json.loads(out("ip", "-j", "addr"))
             for a in dev.get("addr_info", []) if a.get("scope") == "global"}
    remote = set()
    for kind in ("A", "AAAA"):
        response = json.loads(out("curl", "-q", "-fsS", "--max-time", "12",
                                  f"https://dns.google/resolve?name={domain}&type={kind}"))
        require(response.get("Status") == 0, f"Ошибка DNS {kind}. Проверьте зону и делегирование.")
        remote.update(ipaddress.ip_address(a["data"]) for a in response.get("Answer", [])
                      if a["type"] in (1, 28))
    require(any(ip.version == 4 for ip in remote) and remote <= local,
            "Нужна прямая A-запись на IPv4 интерфейса VPS. Проверьте также AAAA, NAT и CDN.")
    print("DNS совпадает с адресами этого VPS.")


def ssh_ports():
    cfg = out("sshd", "-T")
    ports = {int(p) for p in re.findall(r"^port (\d+)$", cfg, re.M)}
    live = set()
    for line in out("ss", "-H", "-ltnp").splitlines():
        p = int(line.split()[3].rsplit(":", 1)[1])
        if '"sshd"' in line or ('"systemd"' in line and p in ports):
            live.add(p)
    require(live, "Не обнаружен открытый SSH-порт. UFW не изменён.")
    return live


def configure_ufw(port, expected_ssh):
    ports = ssh_ports()
    require(expected_ssh is None or expected_ssh in ports,
            "Переданный порт SSH не подтверждён. UFW не изменён.")
    current = out("ufw", "status").splitlines()
    require(current and current[0] in ("Status: active", "Status: inactive"),
            "Не удалось определить состояние UFW. Правила не изменены.")
    inactive = current[0] == "Status: inactive"
    # A blanket SSH allow rule would bypass existing source restrictions.
    if inactive:
        saved = out("ufw", "show", "added")
        require(not re.search(r"^\s*ufw\s+", saved, re.M),
                "UFW отключён, но содержит правила. Проверьте их и включите UFW вручную с доступом по SSH.")
        print("Открываю SSH для всех адресов на портах:", sorted(ports))
        for p in sorted(ports):
            run("ufw", "allow", f"{p}/tcp")
    else:
        print("UFW активен. Правила SSH оставлены без изменений.")
    run("ufw", "allow", "80/tcp")
    run("ufw", "allow", f"{port}/udp")
    if inactive:
        run("ufw", "default", "deny", "incoming")
        run("ufw", "default", "allow", "outgoing")
        run("ufw", "--force", "enable")
    status = out("ufw", "status", "verbose")
    print(status)
    require("Status: active" in status, "UFW не активирован.")
    if "Default: deny (incoming)" not in status:
        print("Проверьте существующую входящую политику UFW. Она оставлена без изменений.")
    print("Проверьте вторую SSH-сессию и правила у хостера. Первую сессию пока не закрывайте.")


def download():
    require(platform.machine() in DIGEST, "Нужен amd64 или arm64.")
    arch, sha = DIGEST[platform.machine()]
    url = f"https://github.com/HyNetworks/hysteria/releases/download/app/v{VERSION}/hysteria-linux-{arch}"
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "hysteria"
        run("curl", "-q", "-fLsS", "--proto", "=https", "--retry", "2",
            "--max-time", "180", "-o", path, url)
        data = path.read_bytes()
        require(hashlib.sha256(data).hexdigest() == sha, "SHA-256 не совпадает. Установка остановлена.")
        return data


def check():
    run("systemctl", "is-enabled", UNIT.name)
    run("systemctl", "is-active", UNIT.name)
    pid = out("systemctl", "show", "-p", "MainPID", "--value", UNIT.name)
    require(pid.isdigit() and int(pid) > 0, "Нет активного процесса HY2.")
    lines = [s for s in out("ss", "-H", "-lunp").splitlines() if f"pid={pid}," in s]
    require(lines, "Нет слушающего UDP-сокета HY2.")
    print(*lines, sep="\n")


def start(port):
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", UNIT.name)
    for _ in range(60):
        if active(UNIT.name):
            pid = out("systemctl", "show", "-p", "MainPID", "--value", UNIT.name)
            if pid != "0" and f"pid={pid}," in out("ss", "-H", "-lunp", f"sport = :{port}"):
                check()
                print("Личная ссылка: sudo hy2-setup link")
                return
        time.sleep(2)
    raise SystemExit("Проверьте DNS, firewall и sudo journalctl -u hysteria-server -n 40. "
                     "После исправления: sudo systemctl restart hysteria-server")


def install(a):
    domain = valid_domain(a.domain)
    require(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", a.email), "Проверьте email.")
    require(1 <= a.port <= 65535, "UDP-порт вне диапазона.")
    require('VERSION_ID="24.04"' in Path("/etc/os-release").read_text()
            and 'ID=ubuntu' in Path("/etc/os-release").read_text(), "Для установки нужна Ubuntu 24.04.")
    require(Path("/run/systemd/system").is_dir(), "Нужен systemd.")
    require(platform.machine() in DIGEST, "Требуется amd64/arm64.")
    for p in (CFG, UNIT, BIN, TOOL, Path("/var/lib/hy2-server")):
        require(not os.path.lexists(p), f"{p} уже существует. Ничего не перезаписываю.")
    require(not CFG.parent.is_symlink() and not CFG.parent.exists(), "Проверьте /etc/hysteria.")
    require(not shutil.which("hysteria") and run("systemctl", "cat", UNIT.name,
            capture=True, check=False).returncode != 0, "Обнаружена существующая установка HY2.")
    for what in ("passwd", "group"):
        require(run("getent", what, OWNER, check=False, capture=True).returncode == 2,
                f"Проверьте существующую запись {OWNER}.")
    require(not out("ss", "-H", "-ltn", "sport = :80"), "TCP/80 занят.")
    require(not out("ss", "-H", "-lun", f"sport = :{a.port}"), "Порт HY2 занят.")
    require(a.ssh_port is None or a.ssh_port in ssh_ports(), "Проверьте порт SSH.")
    print(f"Домен {domain}, UDP/{a.port}, HTTP-01 TCP/80. SSH-порты:", sorted(ssh_ports()))
    print("Сервер должен быть выделен под VPN. Проверьте доступ к консоли хостера.")
    if not a.yes:
        require(input("Установить HY2, обновить пакеты и настроить UFW? Введите YES: ") == "YES", "Отменено.")
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    run("apt-get", "update")
    run("apt-get", "install", "-y", "curl", "ca-certificates", "python3-yaml", "ufw")
    dns_check(domain)
    data = download()
    pair = passwords(load_config(a.restore)) if a.restore else None
    cfg = make_config(domain, a.email, a.port, pair)
    if not a.skip_upgrade:
        run("apt-get", "-y", "-o", "Dpkg::Options::=--force-confold", "upgrade")
    configure_ufw(a.port, a.ssh_port)
    run("useradd", "--system", "--user-group", "--home-dir", "/var/lib/hy2-server",
        "--no-create-home", "--shell", "/usr/sbin/nologin", OWNER)
    gid = pwd.getpwnam(OWNER).pw_gid
    CFG.parent.mkdir(mode=0o750)
    os.chown(CFG.parent, 0, gid)
    os.chmod(CFG.parent, 0o750)
    create(CFG, yaml_module().safe_dump(cfg, sort_keys=False).encode(), 0o640, gid)
    create(BIN, data, 0o755)
    create(UNIT, UNIT_TEXT.encode(), 0o644)
    create(TOOL, Path(__file__).read_bytes(), 0o755)
    start(a.port)
    if Path("/var/run/reboot-required").exists():
        print("Ubuntu рекомендует перезагрузку. Выполните её отдельно после проверки SSH.")
    if a.ssh == "off":
        print("Настройки входа по SSH оставлены без изменений.")
        return
    if a.ssh == "offer" or (sys.stdin.isatty() and not a.yes):
        for account in pwd.getpwall():
            if not (1000 <= account.pw_uid < 65534):
                continue
            authorized = Path(account.pw_dir) / ".ssh/authorized_keys"
            if authorized.is_file() and authorized.stat().st_size:
                print("Для запрета паролей и входа root войдите по ключу во ВТОРОЙ сессии")
                print("под обычным пользователем с sudo и выполните:")
                print('sudo hy2-setup ssh-lock "$SSH_CONNECTION"')
                return
    print("SSH оставлен без изменений. После настройки ключей см. ssh-lock.")


def session(connection, since):
    user = os.environ.get("SUDO_USER", "")
    require(user and user != "root" and pwd.getpwnam(user).pw_uid != 0,
            "Войдите обычным пользователем с sudo и ключом.")
    parts = connection.split()
    require(len(parts) == 4, 'Передайте "$SSH_CONNECTION" из SSH-сессии.')
    ip, port, dest, dport = parts
    ipaddress.ip_address(ip)
    ipaddress.ip_address(dest)
    require(port.isdecimal() and dport.isdecimal(), "Проверьте SSH_CONNECTION.")
    log = out("journalctl", "--no-pager", "-q", "-o", "cat", "-t", "sshd",
              "--since", f"@{since}")
    prefix = f"Accepted publickey for {user} from {ip} port {port} "
    require(any(line.startswith(prefix) for line in log.splitlines()),
            "Свежий вход по ключу не подтверждён в журнале sshd. Откройте новую SSH-сессию.")
    return user, ip, dest, dport


def verify_policy(user, ip, dest, port):
    run("sshd", "-t")
    for who in (user, "root"):
        spec = f"user={who},host={ip},addr={ip},laddr={dest},lport={port}"
        effective = set(out("sshd", "-T", "-C", spec).splitlines())
        require({"pubkeyauthentication yes", "passwordauthentication no",
                 "kbdinteractiveauthentication no", "permitrootlogin no"} <= effective,
                "Настройки SSH перекрыты другой конфигурацией.")
        if who == user:
            require(any(s in effective for s in ("authenticationmethods any",
                                                  "authenticationmethods publickey")),
                    "Обнаружена сложная аутентификация SSH. Требуется ручная настройка.")


def rollback():
    if DROP.exists():
        require(DROP.read_text() == SSH_TEXT, "Файл SSH изменён вручную. Проверьте конфигурацию.")
        DROP.unlink()
    run("sshd", "-t")
    run("systemctl", "reload", "ssh.service")
    STATE.unlink(missing_ok=True)
    print("Изменения SSH отменены.")


def lock_ssh(connection):
    require(TOOL.exists() and Path(__file__).samefile(TOOL), "Используйте установленную hy2-setup.")
    require(not os.path.lexists(DROP) and not os.path.lexists(STATE)
            and not active(TIMER + ".timer"), "Уже есть правило или запланирован откат.")
    account = session(connection, int(time.time()) - 600)
    run("sshd", "-t")
    require(active("ssh.service"), "Служба ssh.service не активна.")
    print("Будут отключены SSH-пароли, интерактивный вход по паролю и прямой вход root.")
    print("Убедитесь, что у всех администраторов есть ключи. Оставьте эту сессию открытой.")
    require(input("Подтвердите словом LOCK: ") == "LOCK", "Отменено.")
    run("systemd-run", "--unit=" + TIMER, "--on-active=5min", "--timer-property=AccuracySec=1s",
        TOOL, "ssh-rollback")
    try:
        create(DROP, SSH_TEXT.encode(), 0o644)
        verify_policy(*account)
        run("systemctl", "reload", "ssh.service")
        stamp = {"time": int(time.time()), "connection": connection, "user": account[0]}
        create(STATE, json.dumps(stamp).encode(), 0o600)
    except BaseException:
        rollback()
        raise
    print("В течение 4 минут войдите по ключу в НОВОМ окне под тем же пользователем.")
    print('В новом окне: sudo hy2-setup ssh-keep "$SSH_CONNECTION"')
    print("Без подтверждения изменения SSH отменятся. До этого не перезагружайте VPS.")


def keep_ssh(connection):
    require(STATE.is_file() and active(TIMER + ".timer"), "Нет ожидающего подтверждения.")
    state = json.loads(STATE.read_text())
    require(time.time() - state["time"] < 270, "Осталось мало времени. Дождитесь отката.")
    require(connection != state["connection"], "Войдите через новую SSH-сессию.")
    account = session(connection, state["time"])
    require(account[0] == state["user"], "Подтвердить должен тот же пользователь.")
    verify_policy(*account)
    run("systemctl", "stop", TIMER + ".timer")
    STATE.unlink()
    print("Вход по ключу подтверждён. Политика SSH сохранена.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    setup = subs.add_parser("install", help="Установка на чистой Ubuntu 24.04")
    setup.add_argument("--domain", required=True)
    setup.add_argument("--email", required=True)
    setup.add_argument("--port", type=int, default=443, help="UDP-порт HY2")
    setup.add_argument("--ssh-port", type=int, help="Проверить текущий порт SSH, не менять его")
    setup.add_argument("--ssh", choices=("auto", "off", "offer"), default="auto",
                       help="Предложение защиты SSH. Само по себе доступ не меняет")
    setup.add_argument("--restore", type=Path, help="Взять два прежних пароля из копии YAML")
    setup.add_argument("--skip-upgrade", action="store_true")
    setup.add_argument("--yes", action="store_true", help="Пропустить подтверждение установки, не SSH")
    link = subs.add_parser("link", help="Показать конфиденциальную ссылку")
    link.add_argument("--config", type=Path, default=CFG)
    link.add_argument("--name", default="HY2")
    subs.add_parser("status")
    key = subs.add_parser("keygen", help="Создать пару Ed25519 на клиентском ПК")
    key.add_argument("--file", type=Path, default=Path.home() / ".ssh/id_ed25519_hy2")
    for name in ("ssh-lock", "ssh-keep"):
        subs.add_parser(name).add_argument("connection")
    subs.add_parser("ssh-rollback")
    a = parser.parse_args()
    if a.action == "keygen":
        require(not os.environ.get("SSH_CONNECTION") and not os.environ.get("SUDO_USER")
                and (not hasattr(os, "geteuid") or os.geteuid() != 0),
                "Создавайте клиентский ключ локально, без sudo.")
        target = a.file.expanduser().absolute()
        require(not os.path.lexists(target) and not os.path.lexists(str(target) + ".pub"),
                "Такой ключ уже есть. Укажите другое имя.")
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Override OpenSSH's default user@host comment on both keys.
        run("ssh-keygen", "-t", "ed25519", "-a", "64", "-C", "hy2-setup", "-f", target)
        print(f"На сервер передаётся только {target}.pub")
        return
    if a.action == "link":
        print(uri(load_config(a.config), a.name))
        return
    require(sys.platform == "linux" and os.geteuid() == 0, "Используйте sudo на Linux.")
    os.umask(0o022)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ["LC_ALL"] = "C"
    if a.action == "status":
        check()
    elif a.action == "install":
        install(a)
    elif a.action == "ssh-lock":
        lock_ssh(a.connection)
    elif a.action == "ssh-keep":
        keep_ssh(a.connection)
    else:
        rollback()


if __name__ == "__main__":
    try:
        main()
    except (OSError, sp.CalledProcessError, ValueError, EOFError) as err:
        sys.exit(f"Ошибка: {err}")
