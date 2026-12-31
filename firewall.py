"""Start a loopback-only Debian NGINX + ModSecurity v3 + CRS lab."""

import argparse
import os
from pathlib import Path


def rotate_audit(audit):
    """Keep just the preceding process log. Only called before NGINX starts."""
    if audit.exists():
        audit.replace(audit.with_suffix(".previous"))
    audit.touch(mode=0o600, exist_ok=False)


def start(root, level):
    rules = sorted((root / "usr/share/modsecurity-crs/rules").glob("*.conf"))
    if not rules or "901-" not in rules[0].name:
        raise RuntimeError("Expected Debian CRS 3 initialization rules")
    audit = Path("audit.json").absolute()
    rotate_audit(audit)
    config = Path("lab.conf").absolute()
    includes = "\n".join(f"Include {p}" for p in rules[1:])
    config.write_text(f"""SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecAuditEngine On
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLogParts ABFHZ
SecAuditLog {audit}
Include {root}/etc/modsecurity/crs/crs-setup.conf
SecAction "id:10001,phase:1,pass,nolog,setvar:tx.paranoia_level={level}"
Include {rules[0]}
SecRule REQUEST_URI "@streq /ready" "id:10002,phase:1,pass,log,msg:'Active PL %{{tx.paranoia_level}}'"
{includes}
""")
    nginx = Path("nginx.conf").absolute()
    nginx.write_text(
        f"""load_module {root}/usr/lib/nginx/modules/ngx_http_modsecurity_module.so;
daemon off;
worker_processes 1;
pid nginx.pid;
error_log stderr warn;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_body_temp_path client;
    proxy_temp_path proxy;
    fastcgi_temp_path fastcgi;
    scgi_temp_path scgi;
    uwsgi_temp_path uwsgi;
    server {{
        listen 127.0.0.1:18080;
        modsecurity on;
        modsecurity_rules_file {config};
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
        str(Path.cwd()),
        "-c",
        str(nginx),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--level", type=int, choices=range(1, 5), required=True)
    args = parser.parse_args()
    start(args.root, args.level)
