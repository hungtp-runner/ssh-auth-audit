import ipaddress
import re
import xml.etree.ElementTree as ET

MAX_INPUT = 1024 * 1024
DIRECTIVES = {"passwordauthentication", "kbdinteractiveauthentication",
              "pubkeyauthentication", "authenticationmethods", "permitrootlogin",
              "usepam", "gssapiauthentication", "hostbasedauthentication"}


def context(data):
    fields = {"target", "user", "client_host", "client_address", "server_address", "server_port"}
    if not isinstance(data, dict) or set(data) != fields:
        raise ValueError("invalid context fields")
    for key in ("target", "client_host"):
        if not isinstance(data[key], str) or len(data[key]) > 253 or not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", data[key]):
            raise ValueError("invalid context hostname")
        if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
               for part in data[key].split(".")):
            raise ValueError("invalid context hostname")
    if not isinstance(data["user"], str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", data["user"]):
        raise ValueError("invalid context user")
    for key in ("client_address", "server_address"):
        try:
            address = ipaddress.ip_address(data[key])
        except (ValueError, TypeError):
            raise ValueError("invalid context address") from None
        if "%" in str(data[key]) or address.is_unspecified or address.is_multicast:
            raise ValueError("invalid context address")
        if not isinstance(data[key], str):
            raise ValueError("context address must be text")
    if type(data["server_port"]) is not int or not 1 <= data["server_port"] <= 65535:
        raise ValueError("invalid context port")
    return dict(data)


def connection_spec(data):
    data = context(data)
    return (f"user={data['user']},host={data['client_host']},addr={data['client_address']},"
            f"laddr={data['server_address']},lport={data['server_port']}")


def effective(raw, supplied_context, provenance="imported_not_attested"):
    supplied_context = context(supplied_context)
    if len(raw) > MAX_INPUT:
        raise ValueError("input too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise ValueError("effective output must be UTF-8") from None
    values = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        pair = line.split(None, 1)
        if len(pair) != 2:
            raise ValueError("malformed effective output")
        key, value = pair[0].lower(), pair[1].strip()
        if key not in DIRECTIVES:
            continue
        if key in values or not value or any(ord(c) < 32 for c in value):
            raise ValueError("duplicate or malformed authentication directive")
        if key not in ("authenticationmethods", "permitrootlogin") and value not in ("yes", "no"):
            raise ValueError("invalid boolean directive")
        values[key] = value
    missing = sorted({"passwordauthentication", "kbdinteractiveauthentication"} - values.keys())
    observations = []
    if values.get("passwordauthentication") == "yes":
        observations.append("password_directive_enabled")
    if values.get("kbdinteractiveauthentication") == "yes":
        observations.append("keyboard_interactive_enabled_may_be_mfa")
    status = "review_required" if observations else ("inconclusive" if missing else "password_directives_disabled")
    return {"schema_version": 1, "evidence_kind": "effective_config", "provenance": provenance,
            "context": supplied_context, "status": status, "directives": values,
            "missing": missing, "observations": observations,
            "limitations": ["One supplied connection context only; imported context is not independently attested",
                            "On-disk config is not proof of a running daemon's loaded state or successful login",
                            "Enabled methods may be constrained by AuthenticationMethods, PAM or access rules",
                            "No compliance, MFA quality or vulnerability verdict is produced"]}


def nmap(raw):
    if len(raw) > MAX_INPUT:
        raise ValueError("input too large")
    # Allow only Nmap's inert bare doctype, never external/internal DTDs/entities.
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("XML must be UTF-8") from None
    text = text.replace("<!DOCTYPE nmaprun>", "", 1)
    if "\x00" in text or "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("XML DTD/entities are not supported")
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, RecursionError):
        raise ValueError("invalid XML") from None
    if root.tag != "nmaprun":
        raise ValueError("expected nmap XML")
    observations = []
    for host in root.findall("host"):
        addresses = [a.get("addr", "") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")]
        if not addresses:
            continue
        try:
            address = str(ipaddress.ip_address(addresses[0]))
        except ValueError:
            raise ValueError("invalid XML address") from None
        for port in host.findall("ports/port"):
            if port.get("protocol") != "tcp":
                continue
            try:
                number = int(port.get("portid", ""))
                if not 1 <= number <= 65535:
                    raise ValueError()
            except ValueError:
                raise ValueError("invalid XML port") from None
            if port.find("state") is None or port.find("state").get("state") != "open":
                continue
            scripts = port.findall("script[@id='ssh-auth-methods']")
            for script in scripts:
                # Structured table only: free-text substring matches are ambiguous.
                methods = []
                for table in script.findall("table[@key='Supported authentication methods']"):
                    for item in table.findall("elem"):
                        value = (item.text or "").strip()
                        if re.fullmatch(r"[a-z][a-z0-9@._-]{0,63}", value):
                            methods.append(value)
                methods = sorted(set(methods))
                flagged = sorted(set(methods) & {"password", "keyboard-interactive"})
                observations.append({"address": address, "port": number, "methods": methods,
                                     "status": "review_required" if flagged else "inconclusive",
                                     "password_related_methods": flagged})
    return {"schema_version": 1, "evidence_kind": "imported_nmap", "provenance": "imported_not_attested",
            "status": "review_required" if any(o["password_related_methods"] for o in observations) else "inconclusive",
            "observations": observations,
            "limitations": ["No scan or authentication attempt was executed by this tool",
                            "Probe user, source and server state may differ from actual users",
                            "No reported method is not evidence of a secure configuration",
                            "Keyboard-interactive may implement MFA; review effective config and PAM"]}
