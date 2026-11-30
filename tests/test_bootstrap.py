"""Инварианты bootstrap.sh и узловых шаблонов.

Смысл этих тестов не в покрытии логики (её исполняет bash), а в том, чтобы скрипт и файлы,
которые он копирует на узел, не разъехались: sed по несуществующей строке не ругается, а
молча оставляет в бою конфиг с placeholder'ом.
"""

import re
from pathlib import Path
import subprocess

import pytest

import host_agent
from host_agent import Agent

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = (ROOT / "bootstrap.sh").read_text("utf-8")
INSTALL = (ROOT / "install.sh").read_text("utf-8")
AWG_TEMPLATE = (ROOT / "host-agent" / "amneziawg" / "awg0.conf.example").read_text("utf-8")
HY2_TEMPLATE = (ROOT / "host-agent" / "hysteria" / "config.yaml.example").read_text("utf-8")
TELEMT_TEMPLATE = (ROOT / "host-agent" / "telemt" / "telemt.toml").read_text("utf-8")
LOCAL_JAIL = (ROOT / "host-agent" / "fail2ban" / "jail.d" / "awg-panel.local.example").read_text("utf-8")
COMPOSE = (ROOT / "docker-compose.yml").read_text("utf-8")


def func_body(name: str, text: str = BOOTSTRAP) -> str:
    match = re.search(rf"^{re.escape(name)}\(\) \{{\n(.*?)^\}}\n", text, re.M | re.S)
    assert match, f"нет функции {name}"
    return match.group(1)


def code(text: str) -> str:
    """Строки кода: комментарии — это рассуждения автора, а не поведение."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def double_quoted_spans(text: str) -> list[str]:
    """Содержимое двойных кавычек: одинарные кавычки и хвостовые комментарии в расчёт не идут."""
    spans: list[str] = []
    buf: list[str] = []
    state, i = None, 0
    while i < len(text):
        ch = text[i]
        if state is None:
            if ch == '"':
                state, buf = "d", []
            elif ch == "'":
                state = "s"
            elif ch == "#":
                break
        elif state == "s":
            if ch == "'":
                state = None
        elif ch == "\\":
            buf.append(text[i:i + 2])
            i += 2
            continue
        elif ch == '"':
            spans.append("".join(buf))
            state = None
        else:
            buf.append(ch)
        i += 1
    return spans


def sed_left_sides(body: str) -> list[str]:
    """Левые части sed-замен в том виде, в каком они обязаны найтись в шаблоне."""
    found = []
    for lhs in re.findall(r'-e "s\|\^?([^"|]+)\|', body):
        lhs = lhs.replace("\\.", ".").rstrip()
        found.append(lhs[:-2].rstrip() if lhs.endswith(".*") else lhs)
    return found


def test_every_stage_is_installed_and_verified() -> None:
    stages = re.search(r"^readonly STAGES=\(([^)]*)\)", BOOTSTRAP, re.M).group(1).split()
    assert stages == ["base", "awg", "panel", "hysteria", "telemt", "mtproxyl", "fail2ban"]
    for stage in stages:
        func_body(f"stage_{stage}")
        func_body(f"verify_{stage}")
    declared = set(re.findall(r"^(?:stage|verify)_(\w+)\(\)", BOOTSTRAP, re.M))
    assert declared == set(stages), f"этапы без пары: {sorted(declared ^ set(stages))}"
    assert re.search(rf'^\s+"stage_\$s"\n\s+"verify_\$s"$', BOOTSTRAP, re.M), "проверка не идёт сразу за установкой"


def test_foreign_code_is_pinned_by_hash() -> None:
    for name in ("TELEMT_SHA256", "HYSTERIA_SHA256", "MTPROXYL_INSTALLER_SHA256"):
        assert re.search(rf"^readonly {name}=[0-9a-f]{{64}}$", BOOTSTRAP, re.M), name
    assert re.search(r"^readonly AMNEZIA_PPA_FINGERPRINT=[0-9A-F]{40}$", BOOTSTRAP, re.M)
    for stage in ("stage_hysteria", "stage_telemt", "stage_mtproxyl"):
        body = code(func_body(stage))
        assert "sha256" in body, f"{stage}: скачивание без сверки хеша"
        assert not re.search(r"curl[^|]*\|\s*(?:bash|sh)\b", body), f"{stage}: чужой код выполняется из pipe"


def test_amnezia_ppa_is_added_only_after_the_fingerprint_matches() -> None:
    body = code(func_body("amnezia_ppa"))
    assert body.index("signing_key_fingerprint") < body.index("abort") < body.index('> "$list"')
    assert "signed-by=" in body


def test_bootstrap_writes_only_keys_the_agent_accepts() -> None:
    """read_config_file падает на unknown key, поэтому новый ключ в agent.conf возможен только вместе с правкой кода агента."""
    written = set(re.findall(r"^ +conf_set ([A-Z0-9_]+)", BOOTSTRAP, re.M))
    assert written, "bootstrap.sh перестал настраивать agent.conf"
    unknown = written - set(host_agent.DEFAULTS)
    assert not unknown, f"агент не знает ключей: {sorted(unknown)}"
    required = {
        "INTERFACE",
        "INTERFACE_CONFIG",
        "HYSTERIA_CONFIG",
        "HYSTERIA_STATS_URL",
        "HYSTERIA_STATS_SECRET",
        "MTPROTO_API_URL",
        "MTPROTO_API_TOKEN",
        "MTPROTO_SERVICE",
    }
    assert required <= written, f"разделы панели останутся без настроек: {sorted(required - written)}"
    # Имя интерфейса агент подставляет в команды awg; без него AWG_IF=wg1 настроит конфиг,
    # а агент останется с дефолтным awg0.
    assert re.search(r'^ +conf_set INTERFACE "\$AWG_IF"$', BOOTSTRAP, re.M)


@pytest.mark.parametrize("stage", ["stage_awg", "stage_hysteria", "stage_telemt"])
def test_sed_substitutions_match_a_real_line_in_the_template(stage: str) -> None:
    """Проверить, что подстановка чего-то касается: несуществующий ключ sed молчит, а узел получает placeholder."""
    templates = {
        "stage_awg": AWG_TEMPLATE,
        "stage_hysteria": HY2_TEMPLATE,
        "stage_telemt": TELEMT_TEMPLATE,
    }
    body = code(func_body(stage))
    lefts = sed_left_sides(body)
    assert lefts, f"{stage}: в этапе нет ни одной sed-подстановки"
    for left in lefts:
        assert left in templates[stage], f"{stage}: в шаблоне нет строки {left!r} — sed не сработает"


def test_templates_hold_no_secrets() -> None:
    for name, text in (
        ("awg0.conf.example", AWG_TEMPLATE),
        ("config.yaml.example", HY2_TEMPLATE),
        ("telemt.toml", TELEMT_TEMPLATE),
        ("awg-panel.local.example", LOCAL_JAIL),
    ):
        assert not re.search(r"[A-Za-z0-9+/]{43}=", text), f"{name}: похоже на настоящий ключ"
        assert not re.search(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", text), f"{name}: похоже на настоящий токен"
    assert "PrivateKey = __GENERATED__" in AWG_TEMPLATE
    assert "HeaderProtectionKey = __GENERATED__" in AWG_TEMPLATE
    assert "password: __OBFS_PASSWORD__" in HY2_TEMPLATE
    assert "secret: __STATS_SECRET__" in HY2_TEMPLATE
    assert re.search(r'^auth_header = ""$', TELEMT_TEMPLATE, re.M)
    assert re.search(r'^bootstrap = ""$', TELEMT_TEMPLATE, re.M)


def test_telemt_listener_has_per_source_syn_limit() -> None:
    """Protect the MTProto listener from rapid reconnect SYN bursts."""
    assert re.search(r'^synlimit = "nftables"$', TELEMT_TEMPLATE, re.M)
    assert re.search(r'^synlimit_seconds = 60$', TELEMT_TEMPLATE, re.M)
    assert re.search(r'^synlimit_hitcount = 54$', TELEMT_TEMPLATE, re.M)
    assert re.search(r'^synlimit_burst = 1$', TELEMT_TEMPLATE, re.M)


def test_client_profile_gets_the_whole_obfuscation_block() -> None:
    """Панель выдаёт клиенту строки [Interface] копией (interface_section), поэтому вычеркнутый из шаблона
    параметр обфускации — это молча нерабочий профиль, а не cosmetic-правка."""

    class _OnlyPath:
        interface_config = ROOT / "host-agent" / "amneziawg" / "awg0.conf.example"

    copied = {line.split(" =")[0] for line in Agent(_OnlyPath()).interface_section()}
    missing = {"MTU", "H1", "H2", "H3", "H4", "S1", "S2", "S3", "S4",
               "Jc", "Jmin", "Jmax", "HeaderProtectionKey", "ContentPaddingAddition",
               "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
               "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"} - copied
    assert not missing, f"в выдаваемый клиенту профиль не попадают: {sorted(missing)}"
    assert not copied & {"Address", "ListenPort", "PrivateKey", "PostUp", "PostDown"}
    assert "__" not in "".join(copied)
    assert int(re.search(r"^Jc = (\d+)", AWG_TEMPLATE, re.M).group(1)) <= 122
    assert "MTU = 1280" in AWG_TEMPLATE


def test_generated_awg_s_values_match_for_random_trailers() -> None:
    """AWG 3.1 recommends equal S1-S4 with RandomTrailers; HeaderProtection requires >= 12."""
    body = code(func_body("stage_awg"))
    assert re.search(r"s=\$\(\( \(RANDOM % 9\) \+ 12 \)\)", body)
    assert all(f"S{i} = ${{s}}" in body for i in range(1, 5))
    assert all(re.search(rf"^S{i} = 16$", AWG_TEMPLATE, re.M) for i in range(1, 5))


def test_existing_awg31_config_is_migrated_without_rotating_shared_keys() -> None:
    body = code(func_body("ensure_awg31_options"))
    assert "HeaderProtectionKey" in body
    assert "backup_once \"$cfg\"" in body
    assert "awg genkey" not in body and "openssl rand" not in body
    assert "normalize_s=0" in body
    assert 's1 != "$s2"' in body and 's1 != "$s3"' in body and 's1 != "$s4"' in body
    assert "${key} = 16" in body
    assert all(key in body for key in (
        "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
        "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies",
    ))
    stage = code(func_body("stage_awg"))
    assert "if ! ensure_awg31_options \"$cfg\"; then config_changed=1; fi" in stage
    assert "systemctl restart awg-panel-peers.service" in stage


def test_awg_verification_checks_live_31_features() -> None:
    body = code(func_body("verify_awg"))
    for command in ("header-protection-key", "content-padding-addition",
                    "random-trailers", "disable-cookies"):
        assert f"awg show $AWG_IF {command}" in body


def test_argument_parsing_consumes_the_value_not_the_flag() -> None:
    """`--skip mtproxyl` обязан добавлять этап, а не строку '--skip': иначе «пропущенный» этап всё равно ставится."""
    branches = dict(re.findall(r"^ +(--[a-z-]+)\) (.*) ;;$", BOOTSTRAP, re.M))
    assert set(branches) == {"--check", "--stage", "--skip", "--force-config"}
    for option in ("--stage", "--skip"):
        assert "${2:" in branches[option] and "shift" in branches[option], option
    main = func_body("main")
    assert main.index("require_root") < main.index("do_check"), "--check пишется до проверки root"
    assert re.search(r'for sk in "\$\{skip_list\[@\]:-\}"', main), "имя этапа в --skip не проверяется"


def test_help_exits_before_any_write_to_the_node() -> None:
    bash = subprocess.run(["bash", "--version"], capture_output=True, text=True)
    if bash.returncode != 0:
        pytest.skip("нет bash")
    run = subprocess.run(
        ["bash", str(ROOT / "bootstrap.sh"), "--help"], capture_output=True, text=True, cwd=ROOT
    )
    assert run.returncode == 0, run.stderr
    assert "--force-config" in run.stdout and "ОСТАНОВ" not in run.stdout
    for leaked in ("set -Eeuo", "readonly ", "umask "):
        assert leaked not in run.stdout, f"в справку попало {leaked!r} — awk вышел за блок комментариев"


def test_every_declared_parameter_is_actually_used() -> None:
    """Параметр, который ни на что не влияет, — ловушка: PANEL_BIND=127.0.0.1 выглядит как настройка режима."""
    declared = re.findall(r"^([A-Z][A-Z0-9_]+)=\$\{[A-Z][A-Z0-9_]+:-", BOOTSTRAP, re.M)
    declared += re.findall(r"^readonly ([A-Z][A-Z0-9_]+)=", BOOTSTRAP, re.M)
    assert declared
    # Строки объявлений сами содержат ${ИМЯ:-...} — в поиске использования их быть не должно.
    body = "\n".join(
        line for line in BOOTSTRAP.splitlines()
        if not re.match(r"^(?:readonly )?[A-Z][A-Z0-9_]+=", line)
    )
    unused = [name for name in set(declared) if not re.search(rf"\$\{{?{name}\b", body)]
    assert not unused, f"нигде не читаются: {sorted(unused)}"


def test_node_configs_survive_a_rerun_without_force_config() -> None:
    for stage in ("stage_awg", "stage_hysteria", "stage_telemt"):
        body = func_body(stage)
        assert "FORCE_CONFIG != 1" in body, f"{stage}: перезапись боевого конфига без флага"
        assert "backup_once" in body, f"{stage}: старое значение не сохраняется"


def test_script_never_reboots_and_never_touches_ssh_or_ufw() -> None:
    """Перезагрузка и режим фильтрации — решения оператора; скрипт их не принимает (см. шапку)."""
    assert "sshd_config" not in BOOTSTRAP
    for token in ("PasswordAuthentication", "PermitRootLogin"):
        for line in BOOTSTRAP.splitlines():
            if token in line:
                assert line.lstrip().startswith("#"), f"упоминание {token} вне комментария: {line}"
    body = code(BOOTSTRAP)
    assert not re.search(r"(?:^|[;&|]\s*)(?:/s?bin/)?(?:reboot|shutdown|poweroff|halt)\b", body, re.M)
    assert not re.search(r"ufw[^\n]*(?:enable|disable|default)", body)


def test_container_health_check_waits_for_the_first_probe() -> None:
    """install.sh возвращается до первой пробы HEALTHCHECK, поэтому healthy нужно дождаться.

    Однострочный grep по статусу из `docker ps` в этот момент видит "(health: starting)"
    и ронял весь этап на заведомо живом узле.
    """
    assert re.search(r'ck "контейнер healthy"\s+panel_is_healthy$', BOOTSTRAP, re.M), \
        "проверка healthy не вызывает ожидание"
    body = code(func_body("panel_is_healthy"))
    assert "{{.State.Health.Status}}" in body and re.search(r"\bsleep\b", body)
    assert re.search(r"^\s+id=\$\(docker ps -q", BOOTSTRAP, re.M), "id контейнера не определяется"


def test_the_database_is_readable_only_by_its_owner() -> None:
    """Права базе задаёт тот, кто её создаёт. chmod в install.sh отрабатывает до `compose up -d
    --build`, то есть на девственном узле — по несуществующему файлу, и база с паролями Hysteria2
    открытым текстом оставалась 0644 (22.04, 09.11); проверка этапа panel на этом и встала.
    umask'ом в docker-compose.yml это не лечится: Compose с узла такое свойство отклоняет.
    640 тоже не годится: группа на файле — primary gid контейнера (999 в образе), а на узле этот
    gid занят чужой системной группой (24.04, 10.11 — systemd-journal), и читающие базу становятся
    читателями «случайной» группы хоста. Поэтому и создаём, и проверяем ровно 600."""
    db = (ROOT / "app" / "db.py").read_text("utf-8")
    assert re.search(r"Path\(path\)\.touch\(0o600\)", db), "база создаётся без явных прав"
    assert 'umask:' not in COMPOSE, "compose с узла не принимает umask — установка встанет на валидации"
    assert re.search(r"-name 'panel\.sqlite3\*' -exec chmod 600", code(func_body("install_host_side", INSTALL))), \
        "уже созданная база не приводится к 600"
    assert re.search(r'ck "БД панели читается только владельцем"\s+bash -c "test \\\$\(stat -c %a .*\) = 600"',
                     code(func_body("verify_panel"))), \
        "проверка этапа panel не требует ровно 600"


def test_no_local_line_expands_a_variable_declared_on_the_same_line() -> None:
    """Все слова `local a=1 b=$a` bash раскрывает до присваиваний, а под `set -u` это abort этапа.

    Так и умер hysteria на первом живом прогоне: `conf=$dir/config.yaml` стояло на одной строке
    с `dir=`, и этап падал ещё до скачивания бинарника — текст скрипта при этом выглядит здоровым.
    """
    offenders = []
    for line in BOOTSTRAP.splitlines():
        stripped = line.strip()
        if not stripped.startswith("local "):
            continue
        declared = set(re.findall(r"\b([a-z_][a-z0-9_]*)=", stripped))
        offenders += [ref for ref in re.findall(r"\$\{?([a-z_][a-z0-9_]*)", stripped) if ref in declared]
    assert not offenders, f"local ссылается на переменную с этой же строки: {offenders}"


def test_no_command_substitution_inside_a_double_quoted_message() -> None:
    """Backticks в двойных кавычках — не пунктуация: bash выполняет их при сборке строки.

    Так предупреждение этапа mtproxyl само запускало `mtproxyl nft zapret2-wscale` и вставляло его
    вывод в середину сообщения (09.11: на узле вместо текста остались обрывки «если … молчит»).
    """
    for name in ("bootstrap.sh", "install.sh"):
        for number, line in enumerate((ROOT / name).read_text("utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            hits = [s for s in double_quoted_spans(line) if "`" in s]
            assert not hits, f"{name}:{number}: в двойных кавычках сработает команда: {hits}"


def test_third_party_installer_does_not_inherit_the_script_umask() -> None:
    """`umask 077` всего скрипта дотягивался до MTProxyL: его `/opt/mtproxyl-zapret2` рождался 0700.

    nfqws2 читает lua уже после `--uid=65534`, поэтому на живом узле (09.11) служба умирала со
    строкой «LUA file … not accessible», а откат оставлял оператору только «служба не активна» и
    ещё три провала — следы установки стираются вместе с правами.
    """
    body = code(func_body("stage_mtproxyl"))
    assert re.search(r"\(\s*\n?\s*umask 022", body), "вызовы mtproxyl не обёрнуты в umask 022"
    assert "chmod -R u+rwX,go+rX /opt/mtproxyl-zapret2" in body, "права уже созданного дерева не чинятся"
    assert re.search(r'ck "nfqws2 после смены UID читает lua"\s+zapret2_lua_readable_by_nobody$',
                     code(func_body("verify_mtproxyl")), re.M), "читаемость lua от nobody не проверяется"
    helper = code(func_body("zapret2_lua_readable_by_nobody"))
    assert "setpriv" in helper and "--reuid" in helper, "проверка выполняется от root, а не от nobody"


def test_operator_address_is_required_in_the_sshd_ignoreip() -> None:
    """Проверка ignoreip панели молчит про sshd: именно так оператор сел в бан со своими клиентами."""
    body = code(func_body("verify_fail2ban"))
    assert re.search(r'\[\[ -n \$OPERATOR_IPS \]\]', body), "адрес оператора в sshd не сверяется"
    assert 'fail2ban-client get sshd ignoreip | grep -qF' in body


def test_panel_ban_does_not_depend_on_docker_having_started() -> None:
    """Перезагрузка 09.11: fail2ban поднялся на пять секунд раньше dockerd, actionstart не нашёл
    DOCKER-USER, и jail awg-panel остался с цепочкой, в которую никто не заходит — баны без эффекта.

    Второй заход (22.04, 09.11) показал, что одной правки actionban мало: Fail2Ban 0.11.2 вызывает
    actioncheck перед каждым баном, при неуспехе «Trying to restore a sane environment» не повторяет
    actionstart и отменяет бан совсем — до actionban очередь не доходит.
    """
    action = (ROOT / "host-agent" / "fail2ban" / "action.d" / "awg-panel-docker.conf").read_text("utf-8")
    jump = r"iptables -C DOCKER-USER -j f2b-<name>.*\|\| iptables -I DOCKER-USER -j f2b-<name>"
    ban = re.search(r"^actionban =.*?(?=^actionunban =)", action, re.M | re.S).group(0)
    assert re.search(jump, ban), "при бане переход в DOCKER-USER не доставляется"
    check = re.search(r"^actioncheck =.*?(?=^actionban =)", action, re.M | re.S).group(0)
    assert re.search(jump, check), "проверка перехода не доставляет его — на 0.11.2 бан не состоится"

    installer = code(func_body("install_fail2ban", INSTALL))
    assert "/etc/systemd/system/fail2ban.service.d" in installer, "drop-in с порядком старта не пишется"
    assert re.search(r"After=docker[.]service", installer), "fail2ban не упорядочен после docker"
    assert "systemctl daemon-reload" in installer, "systemd не перечитал юнит после drop-in"

    body = code(func_body("verify_fail2ban"))
    assert re.search(r'ck "бан панели живёт в DOCKER-USER"', body), "переход в DOCKER-USER не проверяется"
    assert re.search(r'ck "fail2ban стартует после docker"', body), "порядок старта не проверяется"


def test_listener_checks_wait_for_the_process() -> None:
    """`active` у юнита появляется раньше, чем процесс слушает порт: одиночный замер валил этап."""
    for stage, arg in (
        ("verify_hysteria", r'waits udp "\$HY2_PORT"'),
        ("verify_telemt", r'waits tcp "\$TELEMT_PORT"'),
        ("verify_telemt", r'waits_addr "\$TELEMT_API"'),
    ):
        assert re.search(rf"ck [^\n]+ {arg}$", code(func_body(stage)), re.M), f"{stage}: порт не дожидаются"
    for name in ("waits", "waits_addr"):
        body = code(func_body(name))
        assert "seq" in body and re.search(r"\bsleep\b", body), f"{name}: ожидание не ограничено по времени"


def test_operator_ips_is_an_address_not_a_placeholder() -> None:
    """Подсказку `'<ваш egress>'` вставляют в команду буквально; в ignoreip она не защищает, а пустая."""
    body = code(func_body("stage_fail2ban"))
    assert 'valid_operator_ip "$entry"' in body, "формат OPERATOR_IPS не проверяется"
    for text in (BOOTSTRAP, (ROOT / "README.md").read_text("utf-8")):
        assert "ваш egress" not in text, "плейсхолдер вместо адреса — его копируют в команду"


def test_fail2ban_stage_refuses_to_lock_the_operator_out() -> None:
    """Лестница maxretry=2: одна опечатка с домашнего адреса = 30 минут бана, поэтому без OPERATOR_IPS этап не стартует."""
    body = code(func_body("stage_fail2ban"))
    assert re.search(r'\[\[ -n \$OPERATOR_IPS \]\] \|\| abort', body)
    assert "__OPERATOR_IPS__" in body
    assert LOCAL_JAIL.splitlines()[-1].startswith("operator_ip = __OPERATOR_IPS__")
    assert re.search(r"chmod 600 /etc/fail2ban/jail\.d/awg-panel\.local\b", body)
    for local in (ROOT / "host-agent" / "fail2ban" / "jail.d").glob("*.local.example"):
        stem = local.name[: -len(".local.example")]
        assert (local.parent / f"{stem}.conf").exists(), f"{local.name}: под него нечем управлять"
    assert "%(operator_ip)s" in (ROOT / "host-agent" / "fail2ban" / "jail.d" / "awg-panel.conf").read_text("utf-8")


def test_fail2ban_stage_asks_for_the_operator_addresses_in_a_terminal() -> None:
    """OPERATOR_IPS больше не нужен для ручного запуска: этап спрашивает сам — и только там,
    где есть терминал. Из pipe (`ssh -T`, CI) read вернул бы EOF, и этап ушёл бы в бан-политику
    без белого списка, поэтому не-терминал по-прежнему отказывается стартовать."""
    body = code(func_body("stage_fail2ban"))
    assert re.search(r'\[\[ -t 0 \]\] \|\| abort', body), "без терминала этап читает из stdin, чего нельзя"
    assert "ask_operator_ips" in body, "адреса не спрашиваются"
    assert body.index("ask_operator_ips") < body.index("for entry in"), "ответы опроса не проходят валидацию"
    assert re.search(r'\[\[ -n \$OPERATOR_IPS \]\] \|\| abort', body), "пустой ответ опроса не остановил бы этап"

    ask = code(func_body("ask_operator_ips"))
    assert "IFS= read -r entry" in ask, "адреса не считываются одной строкой"
    assert "IFS=', ' read -r -a addresses" in ask, "список нельзя разделить пробелом или запятой"
    assert 'OPERATOR_IPS="${addresses[*]}"' in ask, "ответ не нормализуется для ignoreip"

    # значение из окружения оператор вправе написать и через запятую — в .local оно должно уйти пробелами
    body = code(func_body("stage_fail2ban"))
    assert "OPERATOR_IPS=${OPERATOR_IPS//,/ }" in body, "запятая уехала бы в ignoreip склеенным токеном"
    assert body.index("OPERATOR_IPS=${OPERATOR_IPS//,/ }") < body.index("__OPERATOR_IPS__")


def test_the_survey_asks_and_never_guesses_the_operator_address() -> None:
    """Узел не знает, с каких адресов в него входят сегодня и завтра, поэтому адрес подключения
    (SSH_CLIENT, `who -m`) и egress узла не имеют права попадать в ignoreip молча: подставленный
    адрес — это вечный пропуск для чужого динамического адреса пула провайдера. Опрос спрашивает."""
    ask = code(func_body("ask_operator_ips"))
    for source in ("SSH_CLIENT", "who -m", "detect_egress", "operator_peer", "PUBLIC_HOST"):
        assert source not in ask, f"{source}: источник адреса вернулся в опрос"
    assert "IFS= read -r entry" in ask, "адреса не собираются вводом"
    assert "OPERATOR_IPS по опросу" in ask, "собранный список не виден в логе прогона"
    assert "detect_egress" not in BOOTSTRAP and "operator_peer" not in BOOTSTRAP, \
        "в скрипте живёт предположение об адресе оператора"


def test_the_full_run_ends_with_a_credentials_block() -> None:
    """Пароль печатается на этапе panel, а после него идут ещё этапы — к концу прогона строка
    уезжает за экран. Итог прогона обязан напомнить логин, пароль, путь к нему и смену."""
    body = code(func_body("print_access"))
    assert re.search(r'secret "логин:\s+\$\{ADMIN_LOGIN\}"', body), "логин не печатается"
    assert re.search(r'secret "пароль: \$\(cat "\$pwfile"\)"', body), "пароль не печатается"
    assert "must_change" in body, "нет предупреждения, что пароль надо сменить"
    assert re.search(r'sudo cat \$pwfile', body), "нет пути, где пароль перечитать позже"
    assert "/etc/awg-panel/backup.key" in body, "нет напоминания сохранить ключ резервных копий вне VPS"

    panel = code(func_body("stage_panel"))
    assert panel.count("ADMIN_PASSWORD_FRESH=1") == 1, "флаг свежего пароля выставляется не там"
    assert re.search(r'\$\(cat "\$pwfile"\)', body) and "$ADMIN_PASSWORD_FRESH == 1" in body, \
        "сменённый пароль печатается как действующий"

    main_body = code(func_body("main"))
    assert re.search(r"do_check \|\| warn[^\n]*\n\s*print_access", main_body), "итог прогона не печатается"
    assert main_body.index("print_access") > main_body.index("for s in"), "блок доступа печатается до этапов"


def test_hysteria_auth_and_stats_stay_on_loopback() -> None:
    assert "http://127.0.0.1:${PANEL_PORT}/authenticate" in code(func_body("stage_hysteria"))
    assert re.search(r"^trafficStats:\n  listen: 127\.0\.0\.1:", HY2_TEMPLATE, re.M)
    assert "http://127.0.0.1:$PANEL_PORT/authenticate" in code(func_body("verify_hysteria"))


def test_secrets_leave_the_script_only_through_files_and_environment() -> None:
    body = code(func_body("stage_panel"))
    assert re.search(r'ADMIN_PASSWORD="\$\(cat "\$pwfile"\)"', body)
    assert "./install.sh" in body
    assert 'chmod 600 "$pwfile"' in body
    # пароль установщика показывается оператору — но только в терминал этого запуска и только
    # в момент генерации; в $LOG_FILE (0600, но переживает перезагрузку) секрета быть не должно
    assert re.search(r'^\s+secret "пароль администратора: \$\(cat "\$pwfile"\)"', body, re.M)
    assert re.search(r'^\s+secret "при первом входе .*панель потребует его заменить"', body, re.M)
    printed = re.compile(r'\b(?:echo|log|note|pass|warn|bail|printf)\b[^\n]*cat "\$pwfile"')
    assert [line for line in BOOTSTRAP.splitlines() if printed.search(line)] == []
    helper = re.search(r'^secret\(\) \{.*\}$', BOOTSTRAP, re.M).group(0)
    assert "tee" not in helper and "printf" in helper
    for stage in ("stage_awg", "stage_hysteria", "stage_telemt"):
        text = code(func_body(stage))
        for secret in ("priv", "hpk", "obfs", "stats", "token", "boot"):
            assert not re.search(rf'(?:echo|log|printf|pass|warn|note) "[^"]*\$\{{?{secret}\b', text), f"{stage}: {secret} печатается в лог"


def test_unit_files_are_installable() -> None:
    for unit in (ROOT / "host-agent" / "hysteria").glob("*.service"):
        text = unit.read_text("utf-8")
        assert "[Install]" in text and "WantedBy=" in text, unit.name
        assert re.search(r"^ExecStart=/usr/local/bin/hysteria server -c /etc/hysteria/config.yaml$", text, re.M)


def test_bootstrap_is_executable_after_clone() -> None:
    raw = (ROOT / "bootstrap.sh").read_bytes()
    assert raw.startswith(b"#!/usr/bin/env bash\n")
    assert b"\r\n" not in raw, "CRLF: на узле bash упадёт на первой же строке"
    listing = subprocess.run(
        ["git", "ls-files", "-s", "bootstrap.sh"], cwd=ROOT, capture_output=True, text=True
    )
    if listing.returncode != 0:
        pytest.skip("нет git — режим файла проверить нечем")
    assert listing.stdout.split()[0] == "100755", "после клона sudo ./bootstrap.sh не запустится"


def test_one_command_installer_downloads_source_without_git() -> None:
    installer = (ROOT / "installer.sh").read_text("utf-8")
    assert installer.startswith("#!/usr/bin/env bash\n")
    assert "codeload.github.com/${REPO}/tar.gz/refs/heads/${BRANCH}" in installer
    assert 'tar -tzf "$archive"' in installer, "архив не проверяется перед распаковкой"
    assert '[[ -x "$unpack/bootstrap.sh"' in installer
    assert ".awg-panel-managed-source" in installer, "повторный запуск не защищён от чужого каталога"
    assert "git clone" not in installer and "git fetch" not in installer


def test_system_updates_are_checked_before_installation_and_can_be_skipped() -> None:
    check = code(func_body("check_system_updates"))
    assert "apt-get update" in check
    assert "apt-get -s full-upgrade" in check
    assert "SYSTEM_UPDATE=skip" in check
    assert "apt-get -y full-upgrade" in check
    assert "/var/run/reboot-required" in check
    base = code(func_body("stage_base"))
    assert "apt-get -y full-upgrade" not in base, "base снова обновляет систему без согласия"
    main = code(func_body("main"))
    assert main.index("check_system_updates") < main.index('"stage_$s"'), "обновления проверяются после начала установки"


def test_panel_is_public_by_default_and_loopback_is_opt_in() -> None:
    assert re.search(r"^PANEL_EXPOSE=\$\{PANEL_EXPOSE:-1\}$", BOOTSTRAP, re.M)
    panel = code(func_body("stage_panel"))
    fail2ban = code(func_body("stage_fail2ban"))
    assert "PANEL_EXPOSE == 0" in panel and "--loopback-only" in panel
    assert "PANEL_EXPOSE == 0" in fail2ban and "--loopback-only" in fail2ban
    assert re.search(r'ck "панель слушает внешний интерфейс"\s+waits_addr "0\.0\.0\.0:\$PANEL_PORT"',
                     code(func_body("verify_panel"))), "публичная привязка по умолчанию не проверяется"
    assert "PANEL_EXPOSE=0" in BOOTSTRAP, "нет возможности отключить публичную привязку"


def test_standalone_panel_installer_is_public_by_default() -> None:
    assert "loopback_only=0" in INSTALL
    assert "--loopback-only) loopback_only=1" in INSTALL
    assert "bind=0.0.0.0" in code(func_body("main", INSTALL))
    assert '[[ $bind == 0.0.0.0 ]]' in code(func_body("main", INSTALL)), "UFW rule is not limited to public binding"
    assert "PANEL_BIND=0.0.0.0" in (ROOT / ".env.example").read_text("utf-8")
