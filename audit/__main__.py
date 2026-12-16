import argparse
import json
import os
from pathlib import Path
import subprocess

from .core import MAX_INPUT, connection_spec, context, effective, nmap


def read(path):
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("input too large")
    return raw


def collect(config, ctx, confirmation, runner=subprocess.run):
    ctx = context(ctx)
    if confirmation != "COLLECT-" + ctx["target"]:
        raise ValueError("exact COLLECT-target confirmation is required")
    path = Path(config)
    if not path.is_absolute() or not path.is_file() or path.is_symlink():
        raise ValueError("explicit absolute regular config path is required")
    # Explicit -f avoids unintentionally auditing the controller's default config.
    result = runner(["/usr/sbin/sshd", "-T", "-f", str(path), "-C", connection_spec(ctx)],
                    capture_output=True, timeout=10, check=False,
                    env={"PATH": "/usr/sbin:/usr/bin:/bin", "LANG": "C"})
    if result.returncode:
        raise ValueError("sshd collection failed; review config and local prerequisites privately")
    return effective(result.stdout, ctx, provenance="local_sshd_T_with_supplied_context")


def main():
    parser = argparse.ArgumentParser(description="Offline/read-only SSH authentication evidence audit")
    parser.add_argument("mode", choices=("effective", "nmap", "collect"))
    parser.add_argument("--input", help="imported evidence file; never executed")
    parser.add_argument("--context", help="JSON connection context for effective/collect")
    parser.add_argument("--config", help="absolute local sshd config path for collect")
    parser.add_argument("--confirm", default="")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.mode == "nmap":
            if not args.input or args.context or args.config:
                raise ValueError("nmap mode requires only --input")
            report = nmap(read(args.input))
        else:
            if not args.context:
                raise ValueError("connection context is required")
            ctx = context(json.loads(read(args.context)))
            if args.mode == "effective":
                if not args.input or args.config:
                    raise ValueError("effective mode requires --input and no --config")
                report = effective(read(args.input), ctx)
            else:
                if not args.config or args.input:
                    raise ValueError("collect mode requires --config and no --input")
                report = collect(args.config, ctx, args.confirm)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["status"] == "password_directives_disabled" else 1
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError):
        parser.exit(2, "audit failed: invalid input, missing confirmation or local collection error\n")


if __name__ == "__main__":
    raise SystemExit(main())
