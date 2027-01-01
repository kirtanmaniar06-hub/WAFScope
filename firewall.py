"""WAFScope | Firewall | Configure NGINX, load ModSecurity and CRS, and start the local firewall."""

import argparse
from hashlib import sha256
import os
import shutil
import socket
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path
from shop import LIMIT


def rotate_audit(audit):
    """Keep just the preceding process log. Only called before NGINX starts."""
    if audit.exists():
        audit.replace(audit.with_suffix(".previous"))
    audit.touch(mode=0o600, exist_ok=False)


@contextmanager
def startup_logs(audit):
    """Keep previous evidence recoverable if rotation or exec raises."""
    previous = audit.with_suffix(".previous")
    existed = audit.exists()
    # The open handle survives replacement and closes automatically on exec.
    with ExitStack() as stack:
        backup = stack.enter_context(previous.open("rb")) if previous.exists() else None
        try:
            if existed:
                rotate_audit(audit)
            else:
                audit.touch(mode=0o600, exist_ok=False)
            yield
        except Exception:
            if (
                existed
                and previous.exists()
                and (
                    not backup
                    or not os.path.samestat(os.fstat(backup.fileno()), previous.stat())
                )
            ):
                previous.replace(audit)
                if backup:
                    previous.touch(mode=0o600, exist_ok=False)
                    with previous.open("wb") as out:
                        shutil.copyfileobj(backup, out)
            elif not existed:
                audit.unlink(missing_ok=True)
            raise


def check_listeners():
    """Catch stale workers before rotating evidence. NGINX still owns the final bind."""
    for port in (18080, 18082, 18083):
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError as error:
                raise OSError(f"Cannot bind lab listener 127.0.0.1:{port}") from error


def start(root, level, runtime=None):
    root = root.resolve()
    runtime = (runtime or Path("runtime")).absolute()
    rules = sorted((root / "usr/share/modsecurity-crs/rules").glob("*.conf"))
    if not rules or "901-" not in rules[0].name:
        raise RuntimeError("Expected Debian CRS 3 initialization rules")
    settings = root / "etc/modsecurity/crs"
    if not (settings / "crs-setup.conf").is_file():
        raise FileNotFoundError(settings / "crs-setup.conf")
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = runtime.lstat()
    if runtime.is_symlink() or (
        os.name == "posix"
        and (info.st_uid != os.geteuid() or info.st_mode & 0o777 != 0o700)
    ):
        raise PermissionError(
            f"Use an owned, private runtime directory (0700): {runtime}"
        )
    cwd = Path.cwd()
    audit = cwd / "audit.json"
    for file in (
        audit,
        audit.with_suffix(".previous"),
        runtime / "lab.conf",
        runtime / "nginx.conf",
        runtime / "nginx.pid",
    ):
        if file.is_symlink() or (
            file.exists() and (not file.is_file() or file.stat().st_nlink != 1)
        ):
            raise FileExistsError(file)
    for name in ("client", "proxy", "fastcgi", "scgi", "uwsgi"):
        folder = runtime / name
        if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
            raise FileExistsError(folder)

    # Relative aliases keep paths containing spaces compatible with CRS 3.
    targets = {"evidence": cwd, "crs": rules[0].parent, "settings": settings}
    for name, target in targets.items():
        link = runtime / name
        if link.is_symlink():
            if link.resolve() != target:
                raise FileExistsError(link)
        elif link.exists():
            raise FileExistsError(link)

    executable = root / "usr/sbin/nginx"
    args = ["-e", "stderr", "-p", str(runtime), "-c", str(runtime / "nginx.conf")]
    with ExitStack() as rollback:
        for name, target in targets.items():
            link = runtime / name
            if not link.is_symlink():
                link.symlink_to(target, target_is_directory=True)
                rollback.callback(link.unlink, missing_ok=True)
        for path in (runtime / "nginx.conf", runtime / "lab.conf"):
            if path.exists():
                rollback.callback(path.write_bytes, path.read_bytes())
            else:
                rollback.callback(path.unlink, missing_ok=True)
        render(root, level, runtime, rules)
        # nginx -t may open the configured audit file. Never rotate it for a
        # rejected candidate, and remove a newly created empty probe file.
        new_log = not audit.exists()
        try:
            subprocess.run(
                [executable, "-t", *args], cwd=runtime, check=True, timeout=20
            )
        finally:
            if new_log and audit.exists() and audit.stat().st_size == 0:
                audit.unlink()
        check_listeners()
        with startup_logs(audit):
            try:
                os.chdir(runtime)
                os.execl(executable, "nginx", *args)
            finally:
                os.chdir(cwd)
        rollback.pop_all()


def render(root, level, runtime, rules):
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
SecRule REQUEST_URI "@streq /ready" "id:10003,phase:2,pass,log,msg:'Inbound threshold %{{tx.inbound_anomaly_score_threshold}}'"
""")
    # Identify the actual ModSecurity input files, including the installed CRS.
    digest = sha256()
    for source in [config, root / "etc/modsecurity/crs/crs-setup.conf", *rules]:
        digest.update(sha256(source.read_bytes()).digest())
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
        listen 127.0.0.1:18083;
        add_header X-Lab-Config {digest.hexdigest()} always;
        add_header X-Lab-Mode baseline always;
        add_header X-Lab-Upstream $upstream_status always;
        modsecurity off;
        location / {{ proxy_pass http://127.0.0.1:18081; }}
    }}
    server {{
        listen 127.0.0.1:18080;
        add_header X-Lab-Mode protected always;
        add_header X-Lab-Config {digest.hexdigest()} always;
        add_header X-Lab-Upstream $upstream_status always;
        modsecurity on;
        modsecurity_rules_file "{config}";
        location / {{ proxy_pass http://127.0.0.1:18081; }}
    }}
}}
"""
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("--level", type=int, choices=range(1, 5), required=True)
    parser.add_argument("--runtime", type=Path)
    args = parser.parse_args()
    start(args.root, args.level, args.runtime)
