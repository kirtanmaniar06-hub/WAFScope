"""WAFScope | Firewall | Configure NGINX, load ModSecurity and CRS, and start the local firewall."""

import argparse
import os
from pathlib import Path
from shop import LIMIT


def rotate_audit(audit):
    """Keep just the preceding process log. Only called before NGINX starts."""
    if audit.exists():
        audit.replace(audit.with_suffix(".previous"))
    audit.touch(mode=0o600, exist_ok=False)


def start(root, level, runtime=None):
    root = root.resolve()
    runtime = (runtime or Path("runtime")).absolute()
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    rules = sorted((root / "usr/share/modsecurity-crs/rules").glob("*.conf"))
    if not rules or "901-" not in rules[0].name:
        raise RuntimeError("Expected Debian CRS 3 initialization rules")
    audit = Path("audit.json").absolute()
    rotate_audit(audit)
    os.chdir(runtime)
    # libmodsecurity 3 rejects whitespace even in quoted Include and
    # SecAuditLog arguments. Keep these paths relative to the private prefix.
    for name, target in (
        ("evidence", audit.parent),
        ("crs", rules[0].parent),
        ("settings", root / "etc/modsecurity/crs"),
    ):
        link = runtime / name
        if link.is_symlink():
            link.unlink()
        link.symlink_to(target, target_is_directory=True)
    config = runtime / "lab.conf"
    includes = "\n".join(f"Include crs/{p.name}" for p in rules[1:])
    config.write_text(f"""SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit {LIMIT}
SecRequestBodyNoFilesLimit {LIMIT}
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecAuditEngine On
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLogParts ABFHZ
SecAuditLog evidence/audit.json
Include settings/crs-setup.conf
SecAction "id:10001,phase:1,pass,nolog,setvar:tx.paranoia_level={level}"
Include crs/{rules[0].name}
SecRule REQUEST_URI "@streq /ready" "id:10002,phase:1,pass,log,msg:'Active PL %{{tx.paranoia_level}}'"
{includes}
""")
    nginx = runtime / "nginx.conf"
    nginx.write_text(
        f"""load_module "{root}/usr/lib/nginx/modules/ngx_http_modsecurity_module.so";
daemon off;
worker_processes 1;
pid nginx.pid;
error_log stderr warn;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_max_body_size {LIMIT};
    client_body_temp_path client;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    scgi_temp_path scgi;
    uwsgi_temp_path uwsgi;
    server {{
        listen 127.0.0.1:18082;
        location = /healthz {{ return 204; }}
        location / {{ return 404; }}
    }}
    server {{
        listen 127.0.0.1:18080;
        modsecurity on;
        modsecurity_rules_file "{config}";
        location / {{ proxy_pass http://127.0.0.1:18081; }}
    }}
}}
"""
    )
    os.execl(
        root / "usr/sbin/nginx",
        "nginx",
        "-e",
        "stderr",
        "-p",
        str(runtime),
        "-c",
        str(nginx),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--level", type=int, choices=range(1, 5), required=True)
    parser.add_argument("--runtime", type=Path)
    args = parser.parse_args()
    start(args.root, args.level, args.runtime)
