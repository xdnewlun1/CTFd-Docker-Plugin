import traceback

from CTFd.plugins.challenges import BaseChallenge, CHALLENGE_CLASSES, get_chal_class
from CTFd.plugins.flags import get_flag_class
from CTFd.utils.user import get_ip
from CTFd.utils.uploads import delete_file
from CTFd.plugins import register_plugin_assets_directory, bypass_csrf_protection
from CTFd.schemas.tags import TagSchema
from CTFd.models import db, ma, Challenges, Teams, Users, Solves, Fails, Flags, Files, Hints, Tags, ChallengeFiles
from CTFd.utils.decorators import admins_only, authed_only, during_ctf_time_only, require_verified_emails
from CTFd.utils.decorators.visibility import check_challenge_visibility, check_score_visibility
from CTFd.utils.user import get_current_team
from CTFd.utils.user import get_current_user
from CTFd.utils.user import is_admin, authed
from CTFd.utils.config import is_teams_mode
from CTFd.api import CTFd_API_v1
from CTFd.api.v1.scoreboard import ScoreboardDetail
import CTFd.utils.scores
from CTFd.api.v1.challenges import ChallengeList, Challenge
from flask_restx import Namespace, Resource
from flask import request, Blueprint, jsonify, abort, render_template, url_for, redirect, session as flask_session
# from flask_wtf import FlaskForm
from wtforms import (
    FileField,
    HiddenField,
    PasswordField,
    RadioField,
    SelectField,
    StringField,
    TextAreaField,
    SelectMultipleField,
    BooleanField,
)
# from wtforms import TextField, SubmitField, BooleanField, HiddenField, FileField, SelectMultipleField
from wtforms.validators import DataRequired, ValidationError, InputRequired
from werkzeug.utils import secure_filename
import requests
import tempfile
from CTFd.utils.dates import unix_time
from datetime import datetime, timezone


def _utcnow():
    """Timezone-aware UTC 'now' stripped back to naive-UTC so it stays
    compatible with CTFd's `unix_time()` helper (which calls `.timestamp()` on
    a naive datetime and assumes UTC). `datetime.utcnow()` emits a
    DeprecationWarning on 3.12 and is slated for removal (L-3)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
import ipaddress
import json
import hashlib
import hmac
import os
import socket
import random
import re
import secrets
from urllib.parse import quote as _url_quote
from flask import current_app
from CTFd.plugins import register_admin_plugin_menu_bar

from CTFd.forms import BaseForm
from CTFd.forms.fields import SubmitField
from CTFd.utils.config import get_themes

from pathlib import Path
import yaml


class DockerConfig(db.Model):
    """
	Docker Config Model. This model stores the config for docker API connections.
	"""
    id = db.Column(db.Integer, primary_key=True)
    hostname = db.Column("hostname", db.String(64), index=True)
    tls_enabled = db.Column("tls_enabled", db.Boolean, default=False, index=True)
    ca_cert = db.Column("ca_cert", db.Text)
    client_cert = db.Column("client_cert", db.Text)
    client_key = db.Column("client_key", db.Text)
    repositories = db.Column("repositories", db.String(1024), index=True)
    # Port allocation range for spawned containers (exclusive upper bound).
    port_range_start = db.Column(db.Integer, default=6000)
    port_range_end = db.Column(db.Integer, default=7000)
    # Background reaper TTL (seconds) — defaults to prior hardcoded 2h.
    reaper_ttl_seconds = db.Column(db.Integer, default=7200)
    # Per-team concurrent-container cap (counts distinct challenges).
    max_containers_per_team = db.Column(db.Integer, default=3)
    # Plugin-wide default resource limits (MB, %, counts).
    default_memory_mb = db.Column(db.Integer, default=256)
    default_cpu_percent = db.Column(db.Integer, default=50)
    default_pids_limit = db.Column(db.Integer, default=256)
    default_readonly_rootfs = db.Column(db.Boolean, default=False)
    # Epoch-seconds timestamp until which one worker holds the reaper leader lease.
    # Any worker whose current time > this value may claim the lease via UPDATE.
    reaper_leader_until = db.Column(db.Integer, default=0)


class DockerAuditLog(db.Model):
    """Append-only audit trail for every destructive or state-changing action
    taken by the plugin. Admins can consult this to reconstruct incidents and
    resolve scoring disputes."""
    __tablename__ = 'docker_audit_log'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.Integer, index=True)
    actor_user_id = db.Column(db.Integer, nullable=True, index=True)
    actor_team_id = db.Column(db.Integer, nullable=True, index=True)
    action = db.Column(db.String(32), index=True)
    challenge = db.Column(db.String(256), nullable=True)
    instance_id = db.Column(db.String(128), nullable=True)
    stack_id = db.Column(db.String(64), nullable=True)
    host = db.Column(db.String(128), nullable=True)
    details = db.Column(db.Text, nullable=True)
    # Requestor attribution — critical for IR when an admin session may have
    # been hijacked. Populated in _audit from the current request context.
    ip = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)


class DockerChallengeTracker(db.Model):
    """
	Docker Container Tracker. This model stores the users/teams active docker containers.
	"""
    id = db.Column(db.Integer, primary_key=True)
    team_id = db.Column("team_id", db.String(64), index=True)
    user_id = db.Column("user_id", db.String(64), index=True)
    docker_image = db.Column("docker_image", db.String(64), index=True)
    timestamp = db.Column("timestamp", db.Integer, index=True)
    revert_time = db.Column("revert_time", db.Integer, index=True)
    instance_id = db.Column("instance_id", db.String(128), index=True)
    ports = db.Column('ports', db.String(128), index=True)
    host = db.Column('host', db.String(128), index=True)
    challenge = db.Column('challenge', db.String(256), index=True)
    stack_id = db.Column('stack_id', db.String(64), nullable=True, index=True)
    network_id = db.Column('network_id', db.String(128), nullable=True)

class DockerConfigForm(BaseForm):
    id = HiddenField()
    hostname = StringField(
        "Docker Hostname", description="The Hostname/IP and Port of your Docker Server"
    )
    tls_enabled = RadioField('TLS Enabled?')
    ca_cert = FileField('CA Cert')
    client_cert = FileField('Client Cert')
    client_key = FileField('Client Key')
    repositories = SelectMultipleField('Repositories')
    submit = SubmitField('Submit')


def define_docker_admin(app):
    admin_docker_config = Blueprint('admin_docker_config', __name__, template_folder='templates',
                                    static_folder='assets')

    @admin_docker_config.route("/admin/docker_config", methods=["GET", "POST"])
    @admins_only
    def docker_config():
        docker = DockerConfig.query.filter_by(id=1).first()
        form = DockerConfigForm()
        if request.method == "POST":
            if docker:
                b = docker
            else:
                b = DockerConfig()
            # Snapshot for config-diff auditing (O-5). We never store cert
            # bodies in the log — only whether each cert column was rotated.
            _cfg_snapshot = {
                'hostname': b.hostname,
                'tls_enabled': b.tls_enabled,
                'port_range_start': b.port_range_start,
                'port_range_end': b.port_range_end,
                'reaper_ttl_seconds': b.reaper_ttl_seconds,
                'max_containers_per_team': b.max_containers_per_team,
                'default_memory_mb': b.default_memory_mb,
                'default_cpu_percent': b.default_cpu_percent,
                'default_pids_limit': b.default_pids_limit,
                'default_readonly_rootfs': b.default_readonly_rootfs,
                'repositories': b.repositories,
                '_ca_cert_present': bool(b.ca_cert),
                '_client_cert_present': bool(b.client_cert),
                '_client_key_present': bool(b.client_key),
            }
            def _read_upload(name):
                try:
                    raw = request.files[name].stream.read()
                except Exception:
                    traceback.print_exc()
                    return ''
                if isinstance(raw, bytes):
                    try:
                        return raw.decode('utf-8')
                    except UnicodeDecodeError:
                        return raw.decode('latin-1')
                return raw
            ca_cert = _read_upload('ca_cert')
            client_cert = _read_upload('client_cert')
            client_key = _read_upload('client_key')
            if len(ca_cert) != 0: b.ca_cert = ca_cert
            if len(client_cert) != 0: b.client_cert = client_cert
            if len(client_key) != 0: b.client_key = client_key
            raw_hostname = request.form.get('hostname', '').strip()
            validated = _validate_hostname(raw_hostname)
            if raw_hostname and validated is None:
                # Fail loudly rather than silently saving every other field
                # against the old hostname (M-1). The admin sees an error and
                # can correct the value without thinking the save succeeded.
                abort(400, "Invalid Docker hostname. Use host or host:port only "
                           "(no scheme, path, credentials, or whitespace).")
            b.hostname = validated or ''
            b.tls_enabled = request.form.get('tls_enabled') == "True"
            # Plugin-level knobs (all server-clamped).
            # Cap port_range_start at 65524 so port_range_end (start+10..65535)
            # always has room — see L-8.
            b.port_range_start = _clamp(request.form.get('port_range_start'), 1024, 65524, 6000)
            b.port_range_end = _clamp(request.form.get('port_range_end'),
                                      b.port_range_start + 10, 65535,
                                      max(b.port_range_start + 10, 7000))
            b.reaper_ttl_seconds = _clamp(request.form.get('reaper_ttl_seconds'), 60, 86400, 7200)
            b.max_containers_per_team = _clamp(request.form.get('max_containers_per_team'), 1, 50, 3)
            b.default_memory_mb = _clamp(request.form.get('default_memory_mb'), 16, 16384, 256)
            b.default_cpu_percent = _clamp(request.form.get('default_cpu_percent'), 1, 800, 50)
            b.default_pids_limit = _clamp(request.form.get('default_pids_limit'), 16, 16384, 256)
            b.default_readonly_rootfs = request.form.get('default_readonly_rootfs') == 'True'
            if not b.tls_enabled:
                b.ca_cert = None
                b.client_cert = None
                b.client_key = None
            try:
                b.repositories = ','.join(request.form.to_dict(flat=False)['repositories'])
            except Exception:
                traceback.print_exc()
                b.repositories = None
            db.session.add(b)
            db.session.commit()
            # Compute and log every field whose value changed. Certs never
            # appear in the details — only a boolean flag per column.
            _cfg_new = {
                'hostname': b.hostname,
                'tls_enabled': b.tls_enabled,
                'port_range_start': b.port_range_start,
                'port_range_end': b.port_range_end,
                'reaper_ttl_seconds': b.reaper_ttl_seconds,
                'max_containers_per_team': b.max_containers_per_team,
                'default_memory_mb': b.default_memory_mb,
                'default_cpu_percent': b.default_cpu_percent,
                'default_pids_limit': b.default_pids_limit,
                'default_readonly_rootfs': b.default_readonly_rootfs,
                'repositories': b.repositories,
                '_ca_cert_present': bool(b.ca_cert),
                '_client_cert_present': bool(b.client_cert),
                '_client_key_present': bool(b.client_key),
            }
            changed = []
            for k, old_v in _cfg_snapshot.items():
                if _cfg_new.get(k) != old_v:
                    # Private keys starting with _ map to rotation flags.
                    if k.startswith('_'):
                        changed.append(k.strip('_').replace('_present', '_rotated'))
                    else:
                        changed.append(k)
            _audit('config_save', host=b.hostname,
                   details=f"changed={','.join(changed) if changed else 'none'}")
            docker = DockerConfig.query.filter_by(id=1).first()
        try:
            repos = get_repositories(docker)
        except Exception:
            traceback.print_exc()
            repos = list()
        if len(repos) == 0:
            form.repositories.choices = [("ERROR", "Failed to Connect to Docker")]
        else:
            form.repositories.choices = [(d, d) for d in repos]
        dconfig = DockerConfig.query.first()
        try:
            selected_repos = dconfig.repositories
            if selected_repos is None:
                selected_repos = list()
        except Exception:
            traceback.print_exc()
            selected_repos = []
        return render_template("docker_config.html", config=dconfig, form=form, repos=selected_repos)

    app.register_blueprint(admin_docker_config)


def define_docker_status(app):
    admin_docker_status = Blueprint('admin_docker_status', __name__, template_folder='templates',
                                    static_folder='assets')

    @admin_docker_status.route("/admin/docker_status", methods=["GET", "POST"])
    @admins_only
    def docker_admin():
        docker_tracker = DockerChallengeTracker.query.all()
        teams_mode = is_teams_mode()
        # Build view-model dicts so we never mutate attached ORM instances
        # (autoflush would otherwise write the display name into the id column).
        view_rows = []
        team_cache = {}
        user_cache = {}
        for i in docker_tracker:
            display_team = None
            display_user = None
            if teams_mode:
                tid = i.team_id
                if tid not in team_cache:
                    t = Teams.query.filter_by(id=tid).first()
                    team_cache[tid] = t.name if t else tid
                display_team = team_cache[tid]
            else:
                uid = i.user_id
                if uid not in user_cache:
                    u = Users.query.filter_by(id=uid).first()
                    user_cache[uid] = u.name if u else uid
                display_user = user_cache[uid]
            view_rows.append({
                'id': i.id,
                'team_id': display_team,
                'user_id': display_user,
                'docker_image': i.docker_image,
                'challenge': i.challenge,
                'instance_id': i.instance_id,
                'timestamp': i.timestamp,
            })
        return render_template("admin_docker_status.html", dockers=view_rows)

    app.register_blueprint(admin_docker_status)


def define_docker_audit(app):
    admin_docker_audit = Blueprint('admin_docker_audit', __name__, template_folder='templates',
                                   static_folder='assets')

    @admin_docker_audit.route("/admin/docker_audit", methods=["GET"])
    @admins_only
    def docker_audit():
        # Pagination: ?page=1 (1-indexed), 100 rows per page.
        try:
            page = max(1, int(request.args.get('page', 1)))
        except (TypeError, ValueError):
            page = 1
        per_page = 100
        q = DockerAuditLog.query.order_by(DockerAuditLog.id.desc())
        total = q.count()
        # Clamp page so ?page=9999999999 can't force a huge OFFSET scan (M-6).
        max_page = max(1, (total + per_page - 1) // per_page)
        page = min(page, max_page, 10000)
        rows_raw = q.offset((page - 1) * per_page).limit(per_page).all()
        # Resolve actor names for display (cached; read-only).
        team_cache = {}
        user_cache = {}
        def _team_name(tid):
            if tid is None:
                return None
            if tid not in team_cache:
                t = Teams.query.filter_by(id=tid).first()
                team_cache[tid] = t.name if t else f"#{tid}"
            return team_cache[tid]
        def _user_name(uid):
            if uid is None:
                return None
            if uid not in user_cache:
                u = Users.query.filter_by(id=uid).first()
                user_cache[uid] = u.name if u else f"#{uid}"
            return user_cache[uid]
        rows = [{
            'id': r.id,
            'timestamp': r.timestamp,
            'actor': _team_name(r.actor_team_id) or _user_name(r.actor_user_id) or 'system',
            'action': r.action,
            'challenge': r.challenge,
            'instance_id': r.instance_id,
            'stack_id': r.stack_id,
            'host': r.host,
            'details': r.details,
            'ip': r.ip,
            'user_agent': r.user_agent,
        } for r in rows_raw]
        return render_template("admin_docker_audit.html",
                               rows=rows, page=page, per_page=per_page, total=total)

    app.register_blueprint(admin_docker_audit)


kill_container = Namespace("nuke", description='Endpoint to nuke containers')


@kill_container.route("", methods=['POST'])
class KillContainerAPI(Resource):
    @admins_only
    def post(self):
        # Accept query-string args for backward-compat with the admin UI that
        # still appends ?container=... &all=...; body args also work via
        # request.args + request.form merged lookups below.
        container = request.args.get('container') or request.form.get('container')
        full = request.args.get('all') or request.form.get('all')
        docker_config = DockerConfig.query.filter_by(id=1).first()
        docker_tracker = DockerChallengeTracker.query.all()
        if full == "true":
            deleted_stacks = set()
            # Count standalone containers directly rather than subtracting the
            # stack count from total rows — stack rows are one-per-service, so
            # the subtraction overcounts standalones (M-8).
            standalone_count = 0
            for c in docker_tracker:
                if c.stack_id:
                    if c.stack_id not in deleted_stacks:
                        delete_stack(docker_config, c.stack_id)
                        deleted_stacks.add(c.stack_id)
                else:
                    delete_container(docker_config, c.instance_id)
                    DockerChallengeTracker.query.filter_by(instance_id=c.instance_id).delete()
                    db.session.commit()
                    standalone_count += 1
            _audit('nuke_all',
                   details=f"stacks={len(deleted_stacks)}, containers={standalone_count}")

        elif container != 'null' and container in [c.instance_id for c in docker_tracker]:
            entry = DockerChallengeTracker.query.filter_by(instance_id=container).first()
            target_stack = entry.stack_id if entry else None
            target_challenge = entry.challenge if entry else None
            if entry and entry.stack_id:
                delete_stack(docker_config, entry.stack_id)
            else:
                delete_container(docker_config, container)
                DockerChallengeTracker.query.filter_by(instance_id=container).delete()
                db.session.commit()
            _audit('nuke_one', challenge=target_challenge, instance_id=container,
                   stack_id=target_stack)

        else:
            return {"success": False, "message": "No matching container"}, 404
        return {"success": True}


def _cleanup_cert_files(cert, verify):
    """Best-effort unlink of temp cert files. cert may be a 2-tuple or None; verify may be a path or None."""
    paths = []
    if cert:
        paths.extend(cert)
    if verify:
        paths.append(verify)
    for p in paths:
        if p:
            try:
                Path(p).unlink(missing_ok=True)
            except Exception:
                traceback.print_exc()


# Process-local circuit breaker for Docker API calls. Under a host outage,
# every start request otherwise holds a worker for the full read timeout
# (up to ~7 serial 30 s calls = ~210 s) and the worker pool exhausts (O-4).
# The breaker trips after a small number of consecutive connect failures and
# fails subsequent calls fast until a cooldown elapses.
_DOCKER_BREAKER = {}  # key -> {'fails': int, 'first_fail': epoch, 'open_until': epoch}
_DOCKER_BREAKER_THRESHOLD = 3     # consecutive connect failures to trip
_DOCKER_BREAKER_WINDOW = 30       # seconds in which failures accumulate
_DOCKER_BREAKER_COOLDOWN = 60     # seconds breaker stays open before retrying


def _breaker_key(docker):
    return f"{docker.hostname or '?'}|{bool(getattr(docker, 'tls_enabled', False))}"


def _breaker_is_open(key):
    state = _DOCKER_BREAKER.get(key)
    if not state:
        return False
    now = int(datetime.now(timezone.utc).timestamp())
    return now < state.get('open_until', 0)


def _breaker_record_failure(key):
    now = int(datetime.now(timezone.utc).timestamp())
    state = _DOCKER_BREAKER.setdefault(key, {'fails': 0, 'first_fail': now, 'open_until': 0})
    # Reset the count if we're outside the observation window.
    if now - state.get('first_fail', now) > _DOCKER_BREAKER_WINDOW:
        state['fails'] = 0
        state['first_fail'] = now
    state['fails'] = state.get('fails', 0) + 1
    if state['fails'] >= _DOCKER_BREAKER_THRESHOLD:
        state['open_until'] = now + _DOCKER_BREAKER_COOLDOWN
        state['fails'] = 0


def _breaker_record_success(key):
    state = _DOCKER_BREAKER.get(key)
    if state:
        state['fails'] = 0
        state['open_until'] = 0


def _docker_request(docker, url, *, method='GET', headers=None, data=None, timeout=(3, 30)):
    """Single entry point for every Docker Engine API call this plugin makes.

    Handles TLS (materializes per-call temp cert files and cleans them up in
    `finally`), JSON-encodes dict bodies, sets Content-Type when the caller
    hasn't, and returns a _FailedResponse on network/TLS errors so callers
    can do `.status_code`/`.text` uniformly.

    `url` must be a path starting with `/` (e.g. `/containers/create`).
    """
    # Refuse to talk to a host that no longer passes validation. This protects
    # against DB-corruption or pre-validation rows set by older versions.
    host = _validate_hostname(getattr(docker, 'hostname', None))
    if host is None:
        return _FailedResponse("Docker hostname is missing or invalid.")
    tls = bool(docker.tls_enabled)
    # Refuse plaintext HTTP to anything that isn't on the local loopback
    # (M-SC-1). Combined with H-7's SSRF block, this prevents an admin (or an
    # admin whose session was hijacked) from accidentally shipping client
    # certs / state to a remote daemon over the wire.
    if not tls and os.environ.get('DOCKER_ALLOW_INSECURE_HTTP') != '1':
        host_only = host.split(':', 1)[0]
        if host_only not in ('127.0.0.1', 'localhost', '::1'):
            return _FailedResponse(
                "Refusing plaintext HTTP to non-loopback Docker host. "
                "Enable TLS or set DOCKER_ALLOW_INSECURE_HTTP=1."
            )
    scheme = 'https' if tls else 'http'
    full_url = f"{scheme}://{host}{url}"

    # Fail fast when the circuit breaker is open — the Docker host hasn't
    # answered recently and worker lockup is the default failure mode.
    bkey = _breaker_key(docker)
    if _breaker_is_open(bkey):
        return _FailedResponse("Docker host circuit breaker open; retrying shortly.")

    # Only serialize dict/list bodies. Callers that already have an encoded
    # string pass it through unchanged (none do today, but the shim keeps
    # compatibility with the previous do_request_with_body contract).
    body = None
    if data is not None:
        if isinstance(data, (dict, list)):
            body = json.dumps(data)
            if headers is None:
                headers = {'Content-Type': 'application/json'}
            elif 'Content-Type' not in {k.title(): v for k, v in headers.items()}:
                headers = {**headers, 'Content-Type': 'application/json'}
        else:
            body = data

    cert, verify = (None, None)
    try:
        if tls:
            cert, verify = get_client_cert(docker)
            if cert is None:
                return _FailedResponse("Failed to materialize Docker client certs")
            resp = requests.request(
                method, url=full_url, data=body, headers=headers,
                cert=cert, verify=verify, timeout=timeout,
            )
        else:
            resp = requests.request(
                method, url=full_url, data=body, headers=headers, timeout=timeout,
            )
        _breaker_record_success(bkey)
        return resp
    except (requests.ConnectionError, requests.Timeout) as e:
        # Only connect-class failures trip the breaker — an HTTP 500 from the
        # daemon means the daemon is alive and responding, just unhappy.
        _breaker_record_failure(bkey)
        traceback.print_exc()
        return _FailedResponse(f"{type(e).__name__}: {e}")
    except Exception as e:
        traceback.print_exc()
        return _FailedResponse(f"{type(e).__name__}: {e}")
    finally:
        _cleanup_cert_files(cert, verify)


def do_request(docker, url, headers=None, method='GET'):
    """Legacy shim — kept for callers that only read/delete. Delegates to
    :func:`_docker_request`."""
    return _docker_request(docker, url, method=method, headers=headers)


def _as_bytes(v):
    """Cert material may be stored as str or bytes depending on driver."""
    if v is None:
        return b''
    if isinstance(v, bytes):
        return v
    return v.encode()


def get_client_cert(docker):
    """Materialize CA/client cert/key to temp files. Returns ((client, key), ca) or (None, None) on failure.
    Caller must delete any returned paths (see _cleanup_cert_files)."""
    ca_path = client_path = key_path = None
    try:
        ca_file = tempfile.NamedTemporaryFile(delete=False)
        try:
            ca_file.write(_as_bytes(docker.ca_cert))
        finally:
            ca_file.close()
        ca_path = ca_file.name

        client_file = tempfile.NamedTemporaryFile(delete=False)
        try:
            client_file.write(_as_bytes(docker.client_cert))
        finally:
            client_file.close()
        client_path = client_file.name

        key_file = tempfile.NamedTemporaryFile(delete=False)
        try:
            key_file.write(_as_bytes(docker.client_key))
        finally:
            key_file.close()
        key_path = key_file.name

        return (client_path, key_path), ca_path
    except Exception:
        traceback.print_exc()
        _cleanup_cert_files((client_path, key_path) if (client_path or key_path) else None, ca_path)
        return None, None


def _safe_json(r):
    """Return parsed JSON body from a response, or None on any failure.
    do_request may return [] on exception; handle that too."""
    try:
        return r.json()
    except Exception:
        return None


def _flag_subkey():
    """Derive a plugin-scoped HMAC key from CTFd's SECRET_KEY.

    A raw SECRET_KEY leak still compromises flags (same trust root), but this
    keyed-derivation layer (BLAKE2b with a fixed `person` domain-separator)
    means a SECRET_KEY used for unrelated purposes in other processes cannot
    directly produce our flag values. Matches the option-(a) remediation from
    the H-10 audit finding.
    """
    secret = current_app.config.get('SECRET_KEY')
    if secret is None:
        raise RuntimeError("CTFd SECRET_KEY is not configured")
    if isinstance(secret, str):
        secret = secret.encode()
    return hashlib.blake2b(secret, digest_size=32, person=b'docker-flag').digest()


def _derive_flag(challenge, session_id):
    """Derive a per-session flag for a dynamic-flag challenge.

    HMAC-SHA256(subkey, "docker-flag:<challenge_id>:<session_id>") where subkey
    is a BLAKE2b-domain-separated derivation of CTFd's SECRET_KEY (see
    :func:`_flag_subkey`). Output is NEVER serialized to HTTP responses — it
    is only ever passed to the Docker API as a container environment
    variable and compared against the player's submission on the server."""
    key = _flag_subkey()
    msg = f"docker-flag:{challenge.id}:{session_id}".encode('utf-8')
    digest = hmac.new(key, msg, hashlib.sha256).hexdigest()
    # Floor at 16 hex chars = 2^64 keyspace. 4 hex chars is brute-forceable
    # against CTFd's submission endpoint in minutes (M-1).
    length = _clamp(getattr(challenge, 'dynamic_flag_length', None), 16, 128, 32)
    body = digest[:length]
    prefix = getattr(challenge, 'dynamic_flag_prefix', None) or ''
    suffix = getattr(challenge, 'dynamic_flag_suffix', None) or ''
    return f"{prefix}{body}{suffix}"


def _flag_session_id(challenge_obj=None):
    """Return the session_id used for flag derivation (team id in teams mode,
    user id otherwise). Returns None if no authed context is available."""
    try:
        if is_teams_mode():
            t = get_current_team()
            return t.id if t is not None else None
        u = get_current_user()
        return u.id if u is not None else None
    except Exception:
        return None


# Strip ASCII control chars (C0 except tab/newline, C1, DEL) plus the Unicode
# bidi-override/embedding/isolate range (U+202A..U+202E and U+2066..U+2069).
# These characters have no legitimate use in identifiers or User-Agent strings
# and can reorder / corrupt audit output in `less`, `psql`, or the admin view
# (H-12).
_AUDIT_CTRL_RE = re.compile(
    r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]'
)


def _audit_clean(value, max_len):
    """Return a control-char-free, length-capped string suitable for audit DB
    insert. `None` passes through unchanged."""
    if value is None:
        return None
    s = str(value)
    s = _AUDIT_CTRL_RE.sub('', s)
    return s[:max_len]


# Back-compat alias — details has a lower cap than other fields.
def _audit_sanitize_details(details):
    return _audit_clean(details, 256)


def _audit(action, challenge=None, instance_id=None, stack_id=None,
           host=None, details=None, user_id=None, team_id=None):
    """Write one row to the audit log. Call AFTER the mutation has committed so
    the audit row reflects reality. Failures are logged but never re-raised —
    audit must never break the player's request."""
    try:
        if user_id is None or team_id is None:
            try:
                cu = get_current_user()
                if cu is not None and user_id is None:
                    user_id = cu.id
            except Exception:
                pass
            try:
                if is_teams_mode():
                    ct = get_current_team()
                    if ct is not None and team_id is None:
                        team_id = ct.id
            except Exception:
                pass
        ip_val = None
        ua_val = None
        # Request context may be absent (reaper, startup). Guard gracefully.
        try:
            ip_val = get_ip(req=request)
        except Exception:
            ip_val = None
        try:
            ua = request.headers.get('User-Agent') if request else None
            ua_val = ua[:256] if ua else None
        except Exception:
            ua_val = None
        # Every string field goes through _audit_clean so attacker-controlled
        # data (notably User-Agent and, indirectly, challenge names) can't
        # inject terminal-escape sequences, NULs, or bidi-override runs into
        # the audit log (H-12).
        row = DockerAuditLog(
            timestamp=unix_time(_utcnow()),
            actor_user_id=user_id,
            actor_team_id=team_id,
            action=_audit_clean(action, 32) or 'unknown',
            challenge=_audit_clean(challenge, 256),
            instance_id=_audit_clean(instance_id, 128),
            stack_id=_audit_clean(stack_id, 64),
            host=_audit_clean(host, 128),
            details=_audit_clean(details, 256),
            ip=_audit_clean(ip_val, 45),
            user_agent=_audit_clean(ua_val, 256),
        )
        db.session.add(row)
        db.session.commit()
    except Exception:
        traceback.print_exc()
        # Surface audit-write failures to the app logger so an incident
        # reviewer can distinguish "no events happened" from "audit was
        # failing" (O-8). Never re-raise — audit must not break callers.
        try:
            current_app.logger.error(
                "docker_challenges audit_write_failed action=%s challenge=%s",
                action, challenge,
            )
        except Exception:
            pass
        try:
            db.session.rollback()
        except Exception:
            pass


# host[:port] only — no scheme, path, query, fragment, userinfo, or whitespace.
# Prevents path/fragment injection into the Docker API URL (SSRF primitive H-2)
# and the `//` scheme-confusion variant in L-3.
_HOSTNAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.\-]*(?::\d{1,5})?$')


def _host_is_safe(host_part):
    """Return True if host_part resolves exclusively to routable public
    addresses (i.e. not loopback/link-local/private/reserved/multicast).

    Blocks SSRF to AWS IMDS (169.254.169.254), GCP/Azure metadata, and any
    internal service on the CTFd host's networks (H-7). Operators who
    intentionally run Docker on a private network can set the environment
    variable DOCKER_ALLOW_PRIVATE_HOSTS=1 to opt out of this check.
    """
    if os.environ.get('DOCKER_ALLOW_PRIVATE_HOSTS') == '1':
        return True
    try:
        # Resolve A and AAAA; reject if any address is unsafe.
        infos = socket.getaddrinfo(host_part, None)
    except socket.gaierror:
        # DNS failure — refuse now rather than letting _docker_request fail later.
        return False
    seen = set()
    for family, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if ip_str in seen:
            continue
        seen.add(ip_str)
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if (ip.is_loopback or ip.is_link_local or ip.is_private
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            return False
    return bool(seen)


def _validate_hostname(hostname):
    """Return the normalized hostname if valid, else None. Admin writes pass
    through this on save; _docker_request re-checks at call time to refuse
    requests to stale/invalid configurations."""
    if not hostname:
        return None
    h = hostname.strip()
    if not _HOSTNAME_RE.match(h):
        return None
    # If a port is present, bound-check it.
    host_part = h
    if ':' in h:
        host_part, _, port_part = h.rpartition(':')
        try:
            port = int(port_part)
        except ValueError:
            return None
        if not (1 <= port <= 65535):
            return None
        if not host_part:
            return None
    if not _host_is_safe(host_part):
        return None
    return h


def _clamp(v, lo, hi, default):
    """Return int(v) clamped to [lo, hi], or default if v is None/invalid."""
    if v is None:
        return default
    try:
        iv = int(v)
    except (TypeError, ValueError):
        return default
    if iv < lo:
        return lo
    if iv > hi:
        return hi
    return iv


def _build_host_config(docker_chal, docker_config, base=None):
    """Merge plugin defaults with per-challenge overrides into a Docker HostConfig dict.
    Applies safety hardening (CapDrop=ALL, no-new-privileges) that the admin compose
    allowlist already prevents the challenge author from overriding.

    Any field on docker_chal that is None inherits the plugin default.
    Bounds are clamped server-side so a bad admin input can't pass arbitrary values
    to the Docker API."""
    cfg = dict(base) if base else {}

    mem_mb = _clamp(docker_chal.memory_mb if docker_chal is not None else None,
                    16, 16384, _clamp(docker_config.default_memory_mb, 16, 16384, 256))
    cpu_pct = _clamp(docker_chal.cpu_percent if docker_chal is not None else None,
                     1, 800, _clamp(docker_config.default_cpu_percent, 1, 800, 50))
    pids = _clamp(docker_chal.pids_limit if docker_chal is not None else None,
                  16, 16384, _clamp(docker_config.default_pids_limit, 16, 16384, 256))

    ro_override = getattr(docker_chal, 'readonly_rootfs', None) if docker_chal is not None else None
    if ro_override is None:
        ro = bool(docker_config.default_readonly_rootfs)
    else:
        ro = bool(ro_override)

    cfg.update({
        'Memory': mem_mb * 1024 * 1024,
        'CpuPeriod': 100000,
        'CpuQuota': int(100000 * cpu_pct / 100),
        'PidsLimit': pids,
        'ReadonlyRootfs': ro,
        'CapDrop': ['ALL'],
        'CapAdd': ['NET_BIND_SERVICE'],
        'SecurityOpt': ['no-new-privileges:true'],
        # Bound container log size so a noisy challenge can't fill the host
        # disk via unbounded stdout (M-5).
        'LogConfig': {
            'Type': 'json-file',
            'Config': {'max-size': '10m', 'max-file': '3'},
        },
    })
    if ro:
        # Provide writable tmpfs so apps that need /tmp or /run still function.
        tmpfs = dict(cfg.get('Tmpfs') or {})
        tmpfs.setdefault('/tmp', 'rw,size=64m')
        tmpfs.setdefault('/run', 'rw,size=16m')
        cfg['Tmpfs'] = tmpfs
    return cfg


def _normalize_repo_allowlist(repos):
    """repos may be False/None/'' or a CSV string of allowed repo names.
    Return a set of exact repo names, or None when unfiltered."""
    if not repos:
        return None
    if isinstance(repos, (set, list, tuple)):
        return {str(x).strip() for x in repos if str(x).strip()}
    return {s.strip() for s in str(repos).split(',') if s.strip()}


# For the Docker Config Page. Gets the Current Repositories available on the Docker Server.
def get_repositories(docker, tags=False, repos=False):
    r = do_request(docker, '/images/json?all=1')
    body = _safe_json(r)
    if not isinstance(body, list):
        return []
    allow = _normalize_repo_allowlist(repos)
    result = list()
    for i in body:
        repo_tags = i.get('RepoTags') or []
        if not repo_tags:
            continue
        repo_name = repo_tags[0].split(':')[0]
        if repo_name == '<none>':
            continue
        if allow is not None and repo_name not in allow:
            continue
        result.append(repo_tags[0] if tags else repo_name)
    return list(set(result))


def get_unavailable_ports(docker):
    r = do_request(docker, '/containers/json?all=1')
    body = _safe_json(r)
    if not isinstance(body, list):
        return []
    result = list()
    for i in body:
        for p in i.get('Ports') or []:
            if 'PublicPort' in p:
                result.append(p['PublicPort'])
    return result


def get_required_ports(docker, image):
    r = do_request(docker, f'/images/{_url_quote(str(image), safe="")}/json?all=1')
    body = _safe_json(r)
    if not isinstance(body, dict):
        return []
    exposed = body.get('Config', {}).get('ExposedPorts', {}) or {}
    return list(exposed.keys())


def _image_tag_slug(image):
    """Return a filesystem/docker-safe slug for an image reference. Handles
    untagged ('nginx'), tagged ('nginx:1.25'), and registry-qualified
    ('ghcr.io/org/image:tag') forms without IndexError."""
    ref = str(image)
    # Strip registry/namespace so the slug is short; keep the final component.
    last = ref.rsplit('/', 1)[-1]
    if ':' in last:
        name, tag = last.rsplit(':', 1)
    else:
        name, tag = last, 'latest'
    slug = f"{name}_{tag}"
    # Docker container names must match [a-zA-Z0-9][a-zA-Z0-9_.-]+
    return re.sub(r'[^A-Za-z0-9_.-]', '_', slug)


def _port_range(docker_config):
    """Return (lo, hi) port range from plugin config, clamped to a safe window.
    Defaults to 6000..7000 (hi exclusive). Refuses ranges that overlap common
    privileged/service ports or that are too narrow to meaningfully randomize."""
    lo = _clamp(getattr(docker_config, 'port_range_start', None) if docker_config else None,
                1024, 65534, 6000)
    hi = _clamp(getattr(docker_config, 'port_range_end', None) if docker_config else None,
                lo + 10, 65535, max(lo + 10, 7000))
    return lo, hi


def _pick_free_port(portbl, docker_config=None, max_attempts=2000):
    """Pick a random unused port in [lo, hi) from the configured range.
    Uses secrets.randbelow (os.urandom-backed) so port picks are not affected
    by any other caller re-seeding `random` (M-3).
    Raises if none available after max_attempts to avoid hanging the request."""
    lo, hi = _port_range(docker_config)
    span = hi - lo
    for _ in range(max_attempts):
        p = lo + secrets.randbelow(span)
        if p not in portbl:
            return p
    # Fallback deterministic scan before giving up.
    for p in range(lo, hi):
        if p not in portbl:
            return p
    raise RuntimeError(f"No free host ports available in {lo}-{hi - 1}")


def create_container(docker, image, session_id, portbl, docker_chal=None, extra_env=None):
    needed_ports = get_required_ports(docker, image)
    team_hash = hashlib.md5(str(session_id).encode("utf-8")).hexdigest()[:10]
    container_name = f"{_image_tag_slug(image)}_{team_hash}"
    # Build the list of integer host ports separately from the ExposedPorts
    # dict. The dict keys are "<port>/tcp" (Docker's format for ExposedPorts),
    # but HostPort must be a bare numeric string — reading tmp_ports from
    # assigned_ports.keys() produced "6543/tcp" as HostPort, which Docker
    # either rejects or silently falls back on (C-2).
    assigned_int_ports = []
    assigned_ports = dict()
    for i in needed_ports:
        assigned_port = _pick_free_port(portbl, docker_config=docker)
        portbl.append(assigned_port)
        assigned_int_ports.append(assigned_port)
        assigned_ports['%s/tcp' % assigned_port] = {}
    ports = dict()
    bindings = dict()
    tmp_ports = [str(p) for p in assigned_int_ports]
    for i in needed_ports:
        ports[i] = {}
        bindings[i] = [{"HostPort": tmp_ports.pop()}]
    host_config = _build_host_config(docker_chal, docker, base={'PortBindings': bindings})
    payload = {"Image": image, "ExposedPorts": ports, "HostConfig": host_config}
    if extra_env:
        payload["Env"] = [f"{k}={v}" for k, v in extra_env.items()]
    # container_name is `<slug>_<team_hash>` where _image_tag_slug guarantees
    # safe chars — but escape defensively in case the slug logic changes.
    safe_name = _url_quote(container_name, safe="")
    create_url = f"/containers/create?name={safe_name}"
    delete_url = f"/containers/{safe_name}?force=true"

    container_id = None
    try:
        r = _docker_request(docker, create_url, method='POST', data=payload)
        if getattr(r, 'status_code', 599) == 409:
            # Stale container from a prior run — force-remove and retry once.
            _docker_request(docker, delete_url, method='DELETE')
            r = _docker_request(docker, create_url, method='POST', data=payload)
        result = {}
        try:
            result = r.json() or {}
        except Exception:
            traceback.print_exc()
        if 'Id' not in result:
            raise RuntimeError(f"Docker create failed ({getattr(r, 'status_code', '?')}): {getattr(r, 'text', result)}")
        container_id = result['Id']

        s = _docker_request(docker, f'/containers/{container_id}/start', method='POST')
        # If start returned an error, roll back the orphaned container.
        if getattr(s, 'status_code', 599) >= 400 and s.status_code != 304:
            try:
                delete_container(docker, container_id)
            except Exception:
                traceback.print_exc()
            raise RuntimeError(f"Docker start failed ({s.status_code}): {s.text}")
    except Exception:
        # Any failure after create but before successful start: clean up.
        if container_id:
            try:
                delete_container(docker, container_id)
            except Exception:
                traceback.print_exc()
        raise
    # Preserve the legacy (result, data) tuple so existing callers still work.
    return result, json.dumps(payload)


def delete_container(docker, instance_id):
    headers = {'Content-Type': "application/json"}
    # Defense-in-depth: instance_id today is always a hex digest from Docker,
    # but URL-quote for parity with the rest of the module so future callers
    # can't regress into path injection.
    safe_id = _url_quote(str(instance_id), safe="")
    do_request(docker, f'/containers/{safe_id}?force=true', headers=headers, method='DELETE')
    return True


class _FailedResponse:
    """Sentinel returned when a Docker request itself raises (connection reset,
    timeout, DNS, etc.). Mimics the parts of requests.Response callers use so
    error paths surface the real exception text instead of 'no response'."""
    status_code = 599
    def __init__(self, text):
        self.text = text
    def json(self):
        return {}


def do_request_with_body(docker, url, data=None, headers=None, method='POST'):
    """Legacy shim — kept for historical callers. Delegates to
    :func:`_docker_request`."""
    return _docker_request(docker, url, method=method, headers=headers, data=data)


COMPOSE_DISALLOWED_KEYS = {
    'build',
    'cap_add',
    'cap_drop',
    'cgroup_parent',
    'container_name',
    'devices',
    'dns',
    'extra_hosts',
    'ipc',
    'network_mode',
    'pid',
    'privileged',
    'runtime',
    'security_opt',
    'sysctls',
    'tmpfs',
    'userns_mode',
    'volumes',
    'volumes_from',
}


def parse_compose_content(yaml_str):
    """Parse a docker-compose.yml string into a normalized structure.
    Returns dict with 'services' key. Raises ValueError on invalid/unsupported content."""
    # Pre-scan for alias/anchor abuse before handing off to yaml.safe_load.
    # safe_load blocks object construction but still expands anchors, so a
    # tiny doc like `a: &x [*x,*x]` followed by repeated `*x` can blow up
    # memory during parse (H-8). A small upper bound on `&` and `*` tokens
    # is well above any legitimate compose file but far below an amplification
    # payload.
    if yaml_str is not None:
        anchors = yaml_str.count('&')
        aliases = yaml_str.count('*')
        if anchors > 64 or aliases > 64:
            raise ValueError(
                "compose content contains too many YAML anchors/aliases; "
                "flatten the file or reduce the number of references."
            )
    try:
        doc = yaml.safe_load(yaml_str)
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML: {e}")

    if not isinstance(doc, dict):
        raise ValueError("Compose file must be a YAML mapping")

    services = doc.get('services', {})
    if not services:
        raise ValueError("Compose file must define at least one service under 'services:'")

    result = {}
    for name, svc in services.items():
        if not isinstance(svc, dict):
            raise ValueError(f"Service '{name}' must be a mapping")

        disallowed = COMPOSE_DISALLOWED_KEYS & set(svc.keys())
        if disallowed:
            raise ValueError(f"Service '{name}' uses disallowed keys: {', '.join(disallowed)}")

        image = svc.get('image')
        if not image:
            raise ValueError(f"Service '{name}' must specify an 'image' (build is not supported)")

        # Parse environment
        env = {}
        raw_env = svc.get('environment', {})
        if isinstance(raw_env, list):
            for item in raw_env:
                k, _, v = str(item).partition('=')
                env[k] = v
        elif isinstance(raw_env, dict):
            env = {str(k): str(v) for k, v in raw_env.items()}

        # Parse ports - only services with ports are publicly exposed
        ports = []
        for p in svc.get('ports', []):
            if isinstance(p, dict):
                # Long syntax: {target: 80, published: 8080, protocol: tcp}
                ports.append({
                    'target': int(p['target']),
                    'protocol': p.get('protocol', 'tcp'),
                })
            else:
                # Short syntax: "80", "80/tcp". Host:container form ("8080:80")
                # is rejected because host ports are allocated by the plugin
                # from the admin-configured range — accepting the author's
                # host port would silently be discarded and collide across
                # teams (M-3). Long syntax with `published:` is also ignored
                # for the same reason, but long syntax is at least explicit.
                raw = str(p)
                port_part, _, proto_part = raw.partition('/')
                if ':' in port_part:
                    raise ValueError(
                        f"Service '{name}' port '{raw}': use only the container "
                        "port (e.g. '80' or '80/tcp'); the plugin assigns host "
                        "ports per-team."
                    )
                target = int(port_part)
                protocol = proto_part or 'tcp'
                ports.append({'target': target, 'protocol': protocol})

        depends_on = svc.get('depends_on', [])
        if isinstance(depends_on, dict):
            depends_on = list(depends_on.keys())

        result[name] = {
            'image': image,
            'environment': env,
            'ports': ports,
            'depends_on': depends_on,
            'command': svc.get('command'),
            'entrypoint': svc.get('entrypoint'),
        }

    return {'services': result}


def _topo_sort_services(services):
    """Topological sort of services by depends_on. Returns list of service names."""
    visited = set()
    order = []

    def visit(name):
        if name in visited:
            return
        visited.add(name)
        svc = services.get(name, {})
        for dep in svc.get('depends_on', []):
            if dep in services:
                visit(dep)
        order.append(name)

    for name in services:
        visit(name)
    return order


def create_stack(docker, compose_yaml_str, session_id, challenge_id, portbl, docker_chal=None, extra_env=None):
    """Create a multi-container stack from a compose YAML string.
    session_id is the team_id (teams mode) or user_id — stable across renames.
    docker_chal carries per-challenge resource overrides and network_internal flag.
    extra_env is a dict of env vars injected into every service (e.g. dynamic FLAG).
    Returns dict with stack_id, network_id, and containers list."""
    spec = parse_compose_content(compose_yaml_str)
    services = spec['services']

    user_hash = hashlib.md5(str(session_id).encode('utf-8')).hexdigest()[:10]
    stack_id = f"compose_{challenge_id}_{user_hash}"
    public_host = str(docker.hostname or '').split(':')[0]

    # Step 1: Create isolated network
    net_payload = {
        'Name': stack_id,
        'Driver': 'bridge',
        'Labels': {'ctfd_stack': stack_id},
    }
    if docker_chal is not None and getattr(docker_chal, 'network_internal', False):
        # No egress — services can reach each other but not the internet.
        net_payload['Internal'] = True
    net_resp = do_request_with_body(docker, '/networks/create', data=net_payload)
    # Stale network from a prior failed attempt — remove and retry once.
    if net_resp is not None and net_resp.status_code == 409:
        do_request(docker, f'/networks/{_url_quote(stack_id, safe="")}', method='DELETE')
        net_resp = do_request_with_body(docker, '/networks/create', data=net_payload)
    if net_resp is None or net_resp.status_code >= 400:
        raise RuntimeError(f"Failed to create network: {net_resp.text if net_resp else 'no response'}")
    network_id = net_resp.json().get('Id', '')

    # Step 2: Pre-assign all ports for all services so placeholders can be resolved
    created = []
    order = _topo_sort_services(services)

    # First pass: assign random host ports for every service's exposed ports
    # port_map[service_name][target_port] = assigned_host_port
    port_map = {}
    for svc_name in order:
        svc = services[svc_name]
        port_map[svc_name] = {}
        for p in svc['ports']:
            host_port = _pick_free_port(portbl, docker_config=docker)
            portbl.append(host_port)
            port_map[svc_name][p['target']] = host_port

    def _replace_port_placeholders(value):
        """Replace {{PORT}}, {{PORT_<svc>}}, {{PORT_<svc>_<target>}}, {{HOST}} in a string.
        Service names may contain hyphens, letters, digits, underscores."""
        value = str(value)
        # {{PORT_service_target}} — specific service + target port (e.g. {{PORT_main-app_1339}})
        def repl_full(m):
            s, t = m.group(1), int(m.group(2))
            return str(port_map.get(s, {}).get(t, m.group(0)))
        value = re.sub(r'\{\{PORT_([\w-]+)_(\d+)\}\}', repl_full, value)
        # {{PORT_service}} — first port of a named service (e.g. {{PORT_main-app}})
        def repl_svc(m):
            s = m.group(1)
            ports = port_map.get(s, {})
            return str(next(iter(ports.values()))) if ports else m.group(0)
        value = re.sub(r'\{\{PORT_([\w-]+)\}\}', repl_svc, value)
        # {{HOST}} — the public Docker host (no port)
        value = value.replace('{{HOST}}', public_host)
        # {{PORT}} — first port of the current service (resolved per-service below)
        return value

    try:
        for svc_name in order:
            svc = services[svc_name]
            container_name = f"{stack_id}_{svc_name}"

            # Resolve {{PORT}} for this service's own first port
            own_ports = port_map.get(svc_name, {})
            own_first_port = str(next(iter(own_ports.values()))) if own_ports else ''

            # Build environment list with placeholder substitution
            env_list = []
            for k, v in svc['environment'].items():
                v = _replace_port_placeholders(v)
                v = v.replace('{{PORT}}', own_first_port)
                env_list.append(f"{k}={v}")
            # Inject plugin-managed env vars (e.g. dynamic FLAG) last so admins
            # can't override them via the compose file.
            if extra_env:
                reserved = set(extra_env.keys())
                env_list = [e for e in env_list if e.split('=', 1)[0] not in reserved]
                for k, v in extra_env.items():
                    env_list.append(f"{k}={v}")

            # Also substitute in command/entrypoint
            cmd = svc.get('command')
            if isinstance(cmd, str):
                cmd = _replace_port_placeholders(cmd).replace('{{PORT}}', own_first_port)
            entrypoint = svc.get('entrypoint')
            if isinstance(entrypoint, str):
                entrypoint = _replace_port_placeholders(entrypoint).replace('{{PORT}}', own_first_port)

            # Port bindings from pre-assigned ports
            exposed_ports = {}
            port_bindings = {}
            assigned_host_ports = []
            for p in svc['ports']:
                key = f"{p['target']}/{p['protocol']}"
                exposed_ports[key] = {}
                host_port = port_map[svc_name][p['target']]
                port_bindings[key] = [{'HostPort': str(host_port)}]
                assigned_host_ports.append(f"{host_port}/{p['protocol']}")

            # Build container config
            base_host_cfg = {'NetworkMode': stack_id}
            if port_bindings:
                base_host_cfg['PortBindings'] = port_bindings
            host_cfg = _build_host_config(docker_chal, docker, base=base_host_cfg)
            config = {
                'Image': svc['image'],
                'Env': env_list if env_list else None,
                'HostConfig': host_cfg,
                'NetworkingConfig': {
                    'EndpointsConfig': {
                        stack_id: {
                            'Aliases': [svc_name],
                        }
                    }
                },
            }

            if exposed_ports:
                config['ExposedPorts'] = exposed_ports
            if cmd:
                config['Cmd'] = cmd.split() if isinstance(cmd, str) else cmd
            if entrypoint:
                config['Entrypoint'] = entrypoint.split() if isinstance(entrypoint, str) else entrypoint

            # Remove None values from HostConfig
            config['HostConfig'] = {k: v for k, v in config['HostConfig'].items() if v is not None}

            # Create container — container_name embeds a service name from the
            # admin-authored compose YAML, so escape it before putting it into
            # a Docker API path segment.
            safe_name = _url_quote(container_name, safe="")
            resp = do_request_with_body(docker, f'/containers/create?name={safe_name}', data=config)
            # Stale container from a prior failed attempt — force-remove and retry once.
            if resp is not None and resp.status_code == 409:
                do_request(docker, f'/containers/{safe_name}?force=true', method='DELETE')
                resp = do_request_with_body(docker, f'/containers/create?name={safe_name}', data=config)
            if resp is None or resp.status_code >= 400:
                err = resp.text if resp else 'no response'
                raise RuntimeError(f"Failed to create container '{svc_name}': {err}")

            container_id = resp.json()['Id']

            # Start container
            start_resp = do_request_with_body(docker, f'/containers/{container_id}/start')
            if start_resp is not None and start_resp.status_code >= 400 and start_resp.status_code != 304:
                raise RuntimeError(f"Failed to start container '{svc_name}': {start_resp.text}")

            created.append({
                'service_name': svc_name,
                'instance_id': container_id,
                'image': svc['image'],
                'ports': ','.join(assigned_host_ports) if assigned_host_ports else '',
            })

    except Exception:
        # Rollback: delete any created containers and the network
        for c in created:
            try:
                delete_container(docker, c['instance_id'])
            except Exception:
                traceback.print_exc()
        try:
            do_request(docker, f'/networks/{_url_quote(str(network_id), safe="")}', method='DELETE')
        except Exception:
            traceback.print_exc()
        raise

    return {
        'stack_id': stack_id,
        'network_id': network_id,
        'containers': created,
    }


def delete_stack(docker, stack_id):
    """Delete all containers and network for a compose stack, and clean up DB.

    Only tracker rows whose Docker-side delete actually succeeded (2xx or 404,
    meaning it's already gone) are removed from the DB — anything that failed
    (transient 500, DNS glitch, partial teardown) stays in the tracker so the
    reaper can retry rather than the plugin losing sight of a live container
    whose ports it thinks are free (H-15).
    """
    _ok_codes = (200, 201, 202, 204, 404)
    entries = DockerChallengeTracker.query.filter_by(stack_id=stack_id).all()
    network_id = None
    survivors = set()
    for entry in entries:
        if entry.network_id:
            network_id = entry.network_id
        safe_id = _url_quote(str(entry.instance_id), safe="")
        try:
            resp = do_request(
                docker, f'/containers/{safe_id}?force=true',
                headers={'Content-Type': 'application/json'}, method='DELETE',
            )
            if resp is None or getattr(resp, 'status_code', 599) not in _ok_codes:
                survivors.add(entry.instance_id)
        except Exception:
            traceback.print_exc()
            survivors.add(entry.instance_id)
    if network_id:
        try:
            do_request(
                docker,
                f'/networks/{_url_quote(str(network_id), safe="")}',
                method='DELETE',
            )
        except Exception:
            traceback.print_exc()
    q = DockerChallengeTracker.query.filter_by(stack_id=stack_id)
    if survivors:
        q = q.filter(~DockerChallengeTracker.instance_id.in_(survivors))
    q.delete(synchronize_session=False)
    db.session.commit()
    if survivors:
        # Audit partial teardown so the leftover tracker rows don't look
        # like silent data — the reaper will retry them (O-6).
        _audit('delete_stack_partial', stack_id=stack_id,
               details=f"survivors={len(survivors)}")


# Maximum accepted compose_content size. Covers the common case of a
# multi-service stack with ample comments while bounding parse cost and
# keeping a stored value from becoming an every-start YAML-bomb trigger (H-4).
_COMPOSE_MAX_BYTES = 128 * 1024


def _validate_compose_size(value):
    """Return True if the compose payload is within the size cap. Admin form
    values arrive as str, JSON bodies may contain str. Treat bytes defensively
    in case a caller ever passes bytes directly."""
    if value is None:
        return True
    if isinstance(value, bytes):
        return len(value) <= _COMPOSE_MAX_BYTES
    return len(str(value).encode('utf-8', errors='replace')) <= _COMPOSE_MAX_BYTES


_INT_CHALLENGE_FIELDS = {
    # field -> (lo, hi, default_when_blank)
    'memory_mb':          (16, 16384, None),
    'cpu_percent':        (1, 800, None),
    'pids_limit':         (16, 16384, None),
    'dynamic_flag_length': (16, 128, 32),
}
_BOOL_CHALLENGE_FIELDS = {'readonly_rootfs', 'network_internal', 'dynamic_flag_enabled'}
_STR_CHALLENGE_FIELDS = {'dynamic_flag_prefix', 'dynamic_flag_suffix', 'dynamic_flag_env_name'}


def _coerce_challenge_field(attr, value):
    """Convert form string values into the correct model type, clamping ints.
    Returns (should_set, coerced_value). For blank integer overrides, returns
    (True, None) so the DB column is NULL and inherits the plugin default."""
    if attr in _INT_CHALLENGE_FIELDS:
        lo, hi, default = _INT_CHALLENGE_FIELDS[attr]
        if value is None or str(value).strip() == '':
            return True, default
        return True, _clamp(value, lo, hi, default if default is not None else lo)
    if attr in _BOOL_CHALLENGE_FIELDS:
        if isinstance(value, bool):
            return True, value
        s = str(value).strip().lower()
        return True, s in ('1', 'true', 'on', 'yes')
    if attr in _STR_CHALLENGE_FIELDS:
        if value is None:
            return True, None
        s = str(value)
        # Keep the env-var name sane (Docker accepts more, but POSIX-ish names avoid surprises).
        if attr == 'dynamic_flag_env_name':
            s = re.sub(r'[^A-Za-z0-9_]', '', s) or 'FLAG'
            s = s[:64]
        elif attr == 'dynamic_flag_prefix':
            s = s[:64]
        elif attr == 'dynamic_flag_suffix':
            s = s[:16]
        return True, s if s != '' else None
    return False, None


class DockerChallengeType(BaseChallenge):
    id = "docker"
    name = "docker"
    templates = {
        'create': '/plugins/docker_challenges/assets/create.html',
        'update': '/plugins/docker_challenges/assets/update.html',
        'view': '/plugins/docker_challenges/assets/view.html',
    }
    scripts = {
        'create': '/plugins/docker_challenges/assets/create.js',
        'update': '/plugins/docker_challenges/assets/update.js',
        'view': '/plugins/docker_challenges/assets/view.js',
    }
    route = '/plugins/docker_challenges/assets'
    blueprint = Blueprint('docker_challenges', __name__, template_folder='templates', static_folder='assets')

    @staticmethod
    def update(challenge, request):
        """
		This method is used to update the information associated with a challenge. This should be kept strictly to the
		Challenges table and any child tables.

		:param challenge:
		:param request:
		:return:
		"""
        data = request.form or request.get_json()
        # Reject oversized compose_content before it ever reaches the YAML
        # parser — prevents YAML-bomb / memory-DoS (H-4) and bounds every
        # subsequent per-start parse cost.
        if not _validate_compose_size(data.get('compose_content')):
            abort(413, "compose_content exceeds 128 KB limit.")
        # network_internal has no effect on single-container challenges (H-6).
        # Silently tolerating it would be a misleading security control;
        # reject the combination at save so the admin fixes it now.
        ni_val = str(data.get('network_internal') or '').strip().lower()
        ni_requested = ni_val in ('1', 'true', 'on', 'yes')
        if ni_requested and not (data.get('compose_content') or challenge.compose_content):
            abort(400, "network_internal is only supported on compose challenges.")
        skip_fields = {'docker_mode', 'nonce', 'csrf_token'}
        submitted_keys = set(data.keys())
        for attr, value in data.items():
            if attr in skip_fields:
                continue
            handled, coerced = _coerce_challenge_field(attr, value)
            if handled:
                setattr(challenge, attr, coerced)
            else:
                setattr(challenge, attr, value)

        # Unchecked checkboxes are not submitted at all; treat absence as False
        # so clearing a box on the admin form actually clears the DB column.
        # Only reset booleans whose containing form is present (heuristic: at
        # least one of our known per-challenge fields was submitted).
        form_present = bool(submitted_keys & (
            {'memory_mb', 'cpu_percent', 'pids_limit', 'readonly_rootfs', 'network_internal'}
            | _STR_CHALLENGE_FIELDS | {'dynamic_flag_enabled'}
        ))
        if form_present:
            for bool_field in _BOOL_CHALLENGE_FIELDS:
                if bool_field not in submitted_keys:
                    setattr(challenge, bool_field, False)

        db.session.commit()
        return challenge

    @staticmethod
    def delete(challenge):
        """
		This method is used to delete the resources used by a challenge.

		:param challenge:
		:return:
		"""
        # Tear down any live containers/stacks for this challenge BEFORE we
        # drop the challenge row. Otherwise trackers orphan, live containers
        # keep running until TTL, and recreating a challenge with the same
        # docker_image matches the orphan tracker mid-play (H-16).
        docker_cfg = DockerConfig.query.filter_by(id=1).first()
        orphaned = DockerChallengeTracker.query.filter_by(challenge=challenge.name).all()
        seen_stacks = set()
        for t in orphaned:
            try:
                if t.stack_id:
                    if t.stack_id in seen_stacks:
                        continue
                    seen_stacks.add(t.stack_id)
                    if docker_cfg is not None:
                        delete_stack(docker_cfg, t.stack_id)
                elif docker_cfg is not None:
                    delete_container(docker_cfg, t.instance_id)
            except Exception:
                traceback.print_exc()
        DockerChallengeTracker.query.filter_by(challenge=challenge.name).delete()
        _audit('delete_challenge', challenge=challenge.name,
               details=f"trackers={len(orphaned)} stacks={len(seen_stacks)}")

        Fails.query.filter_by(challenge_id=challenge.id).delete()
        Solves.query.filter_by(challenge_id=challenge.id).delete()
        Flags.query.filter_by(challenge_id=challenge.id).delete()
        files = ChallengeFiles.query.filter_by(challenge_id=challenge.id).all()
        for f in files:
            delete_file(f.id)
        ChallengeFiles.query.filter_by(challenge_id=challenge.id).delete()
        Tags.query.filter_by(challenge_id=challenge.id).delete()
        Hints.query.filter_by(challenge_id=challenge.id).delete()
        DockerChallenge.query.filter_by(id=challenge.id).delete()
        Challenges.query.filter_by(id=challenge.id).delete()
        db.session.commit()

    @staticmethod
    def read(challenge):
        """
		This method is in used to access the data of a challenge in a format processable by the front end.

		:param challenge:
		:return: Challenge object, data dictionary to be returned to the user
		"""
        challenge = DockerChallenge.query.filter_by(id=challenge.id).first()
        data = {
            'id': challenge.id,
            'name': challenge.name,
            'value': challenge.value,
            'docker_image': challenge.docker_image,
            'compose_content': challenge.compose_content,
            'description': challenge.description,
            'category': challenge.category,
            'state': challenge.state,
            'max_attempts': challenge.max_attempts,
            'type': challenge.type,
            'type_data': {
                'id': DockerChallengeType.id,
                'name': DockerChallengeType.name,
                'templates': DockerChallengeType.templates,
                'scripts': DockerChallengeType.scripts,
            }
        }
        # Resource-limit overrides inform DoS budgeting (e.g. "target has 50
        # PIDs; fork-bomb with 45"), and network_internal flags egress
        # availability that helps an attacker choose SSRF targets. Only admins
        # need these fields, so gate them behind is_admin() (M-6).
        try:
            admin_view = is_admin()
        except Exception:
            admin_view = False
        if admin_view:
            data.update({
                'memory_mb': challenge.memory_mb,
                'cpu_percent': challenge.cpu_percent,
                'pids_limit': challenge.pids_limit,
                'readonly_rootfs': challenge.readonly_rootfs,
                'network_internal': challenge.network_internal,
            })
        return data

    @staticmethod
    def create(request):
        """
		This method is used to process the challenge creation request.

		:param request:
		:return:
		"""
        data = request.form or request.get_json()
        if not _validate_compose_size(data.get('compose_content')):
            abort(413, "compose_content exceeds 128 KB limit.")
        # Same network_internal/single-container check as update() (H-6).
        ni_val = str(data.get('network_internal') or '').strip().lower()
        ni_requested = ni_val in ('1', 'true', 'on', 'yes')
        if ni_requested and not data.get('compose_content'):
            abort(400, "network_internal is only supported on compose challenges.")
        # Remove non-model fields from form data
        raw = {k: v for k, v in data.items() if k not in ('docker_mode', 'nonce', 'csrf_token')}
        # Coerce/clamp typed fields before constructing the model so invalid
        # admin input can't pass bogus types into the ORM.
        cleaned = {}
        for k, v in raw.items():
            handled, coerced = _coerce_challenge_field(k, v)
            cleaned[k] = coerced if handled else v
        # If compose mode, ensure docker_image has a placeholder
        if cleaned.get('compose_content') and not cleaned.get('docker_image'):
            cleaned['docker_image'] = 'compose'
        challenge = DockerChallenge(**cleaned)
        db.session.add(challenge)
        db.session.commit()
        return challenge

    @staticmethod
    def attempt(challenge, request):
        """
		This method is used to check whether a given input is right or wrong. It does not make any changes and should
		return a boolean for correctness and a string to be shown to the user. It is also in charge of parsing the
		user's input from the request itself.

		:param challenge: The Challenge object from the database
		:param request: The request the user submitted
		:return: (boolean, string)
		"""

        data = request.form or request.get_json() or {}
        submission = (data.get("submission") or "").strip()
        if not submission:
            return False, "Empty submission"

        # Dynamic flag path — opt-in per challenge. When enabled, static Flags
        # are bypassed for this challenge and the submission is compared
        # (constant-time) against the per-team/user HMAC derivation.
        dchal = DockerChallenge.query.filter_by(id=challenge.id).first()
        if dchal and getattr(dchal, 'dynamic_flag_enabled', False):
            session_id = _flag_session_id(dchal)
            if session_id is None:
                return False, "Incorrect"
            try:
                expected = _derive_flag(dchal, session_id)
            except Exception:
                traceback.print_exc()
                return False, "Incorrect"
            if hmac.compare_digest(submission, expected):
                return True, "Correct"
            return False, "Incorrect"

        # Static flag path (unchanged) — default for challenges that haven't
        # opted into dynamic flags.
        flags = Flags.query.filter_by(challenge_id=challenge.id).all()
        for flag in flags:
            if get_flag_class(flag.type).compare(flag, submission):
                return True, "Correct"
        return False, "Incorrect"

    @staticmethod
    def solve(user, team, challenge, request):
        """
		This method is used to insert Solves into the database in order to mark a challenge as solved.

		:param team: The Team object from the database
		:param chal: The Challenge object from the database
		:param request: The request the user submitted
		:return:
		"""
        data = request.form or request.get_json()
        submission = data["submission"].strip()
        docker = DockerConfig.query.filter_by(id=1).first()

        # Serialize solve() on the single DockerConfig row so two concurrent
        # flag submits can't both pass this check and insert duplicate Solves
        # rows before CTFd's own uniqueness handling catches up (H-11).
        if docker is not None:
            try:
                db.session.query(DockerConfig).filter_by(id=docker.id).with_for_update().first()
            except Exception:
                # Falling through unlocked would reopen the H-11 double-insert
                # race. Bail — CTFd's own flag-handling path still records
                # the attempt, and the player can retry (H-14).
                traceback.print_exc()
                db.session.rollback()
                return

        # Idempotency: if this user/team already has a Solve for this
        # challenge, the container is already gone and re-inserting would
        # double-count on the scoreboard.
        existing_solve_q = Solves.query.filter_by(challenge_id=challenge.id)
        if team is not None:
            existing_solve_q = existing_solve_q.filter_by(team_id=team.id)
        else:
            existing_solve_q = existing_solve_q.filter_by(user_id=user.id)
        if existing_solve_q.first() is not None:
            db.session.rollback()
            return

        try:
            # Identify the tracker by challenge name + session id rather than
            # docker_image. Filtering by image misses the tracker when an admin
            # rewrote challenge.docker_image mid-play, stranding the container
            # past solve (H-17). challenge.name is unique in CTFd.
            if is_teams_mode():
                docker_containers = DockerChallengeTracker.query.filter_by(
                    challenge=challenge.name, team_id=str(team.id)
                ).first()
            else:
                docker_containers = DockerChallengeTracker.query.filter_by(
                    challenge=challenge.name, user_id=str(user.id)
                ).first()
            # Always clear the tracker row even if the Docker API call fails —
            # otherwise the user is blocked by the duplicate-challenge check
            # until the reaper catches up (M-4).
            if docker_containers and docker_containers.stack_id:
                solved_stack = docker_containers.stack_id
                try:
                    delete_stack(docker, solved_stack)
                except Exception:
                    traceback.print_exc()
                _audit('solve_cleanup', challenge=challenge.name,
                       stack_id=solved_stack, details='on-solve')
            elif docker_containers:
                solved_iid = docker_containers.instance_id
                try:
                    delete_container(docker, solved_iid)
                except Exception:
                    traceback.print_exc()
                DockerChallengeTracker.query.filter_by(
                    instance_id=solved_iid
                ).delete()
                _audit('solve_cleanup', challenge=challenge.name,
                       instance_id=solved_iid, details='on-solve')
        except Exception:
            traceback.print_exc()
        solve = Solves(
            user_id=user.id,
            team_id=team.id if team else None,
            challenge_id=challenge.id,
            ip=get_ip(req=request),
            provided=submission,
        )
        db.session.add(solve)
        db.session.commit()
        # trying if this solces the detached instance error...
        #db.session.close()

    @staticmethod
    def fail(user, team, challenge, request):
        """
		This method is used to insert Fails into the database in order to mark an answer incorrect.

		:param team: The Team object from the database
		:param chal: The Challenge object from the database
		:param request: The request the user submitted
		:return:
		"""
        data = request.form or request.get_json()
        submission = data["submission"].strip()
        wrong = Fails(
            user_id=user.id,
            team_id=team.id if team else None,
            challenge_id=challenge.id,
            ip=get_ip(request),
            provided=submission,
        )
        db.session.add(wrong)
        db.session.commit()
        #db.session.close()


class DockerChallenge(Challenges):
    __mapper_args__ = {'polymorphic_identity': 'docker'}
    id = db.Column(None, db.ForeignKey('challenges.id'), primary_key=True)
    docker_image = db.Column(db.String(128), index=True)
    compose_content = db.Column(db.Text, nullable=True)
    # Per-challenge resource overrides. NULL = inherit plugin default.
    memory_mb = db.Column(db.Integer, nullable=True)
    cpu_percent = db.Column(db.Integer, nullable=True)
    pids_limit = db.Column(db.Integer, nullable=True)
    readonly_rootfs = db.Column(db.Boolean, nullable=True)
    # Compose: when True, the stack's bridge network is created with Internal=true
    # so services cannot reach the internet. Single-container path ignores this.
    network_internal = db.Column(db.Boolean, default=False)
    # Dynamic flag opt-in. When enabled, attempt() validates an HMAC-derived flag
    # per team/user and the static Flags table is bypassed for this challenge.
    dynamic_flag_enabled = db.Column(db.Boolean, default=False)
    dynamic_flag_prefix = db.Column(db.String(64), nullable=True)
    dynamic_flag_suffix = db.Column(db.String(16), nullable=True)
    dynamic_flag_length = db.Column(db.Integer, default=32)
    dynamic_flag_env_name = db.Column(db.String(64), default='FLAG')


# API
container_namespace = Namespace("container", description='Endpoint to interact with containers')


@container_namespace.route("", methods=['POST'])
class ContainerAPI(Resource):
    @authed_only
    @during_ctf_time_only
    @require_verified_emails
    def post(self, *args, **kwargs):
        # Mirror the GET handler so modern CTFd clients that use POST for
        # state-changing actions don't 405. All behavior, including auth,
        # cooldowns, and quotas, flows through get().
        return self.get(*args, **kwargs)

    @authed_only
    @during_ctf_time_only
    @require_verified_emails
    def get(self):
        container = request.args.get('name')
        if not container:
            return abort(403, "No container specified")
        challenge_name = request.args.get('challenge')
        if not challenge_name:
            return abort(403, "No challenge name specified")

        docker = DockerConfig.query.filter_by(id=1).first()
        if docker is None:
            return abort(500, "Docker is not configured.")

        # Resolve the challenge the request is for. Names aren't guaranteed unique,
        # so narrow by docker polymorphic identity and bail if we'd be ambiguous.
        candidates = DockerChallenge.query.filter_by(name=challenge_name).all()
        if not candidates:
            return abort(404, "Challenge not found.")
        if len(candidates) > 1:
            return abort(409, "Ambiguous challenge name; please rename challenges to be unique.")
        docker_chal = candidates[0]
        is_compose = bool(docker_chal.compose_content)

        # Enforce that the requested image actually belongs to this challenge.
        # Without this, any authed user can spin up any image pulled on the host.
        if not is_compose:
            if container != docker_chal.docker_image:
                return abort(403, "Requested image does not match this challenge.")
            # Re-check against the CURRENT admin allowlist (repos=...) rather
            # than the host's full image inventory. A challenge's image may
            # have been removed from the allowlist after creation; tightened
            # allowlists must take effect retroactively (L-5).
            if container not in get_repositories(docker, tags=True, repos=docker.repositories):
                return abort(403, f"Container {container} not in the current allowlist.")

        if is_teams_mode():
            session = get_current_team()
        else:
            session = get_current_user()

        if session is None:
            return abort(403, "You must join a team before starting a container.")

        id_field = 'team_id' if is_teams_mode() else 'user_id'

        # Detect stale trackers left over from a teams/users mode flip. Rows
        # written in the opposite mode have the current id_field NULL and the
        # other column populated — they'd be invisible to all subsequent
        # lookups (M-10). Refuse new starts until an admin nukes them.
        other_field = 'user_id' if id_field == 'team_id' else 'team_id'
        stale_mode_row = DockerChallengeTracker.query.filter(
            getattr(DockerChallengeTracker, other_field).isnot(None),
            getattr(DockerChallengeTracker, id_field).is_(None),
        ).first()
        if stale_mode_row is not None:
            return abort(503,
                "Containers exist from a different (team/user) mode. "
                "An admin must clear them before new challenges can start.")

        # Clean up old containers (+2 hours)
        all_trackers = DockerChallengeTracker.query.filter(
            getattr(DockerChallengeTracker, id_field) == str(session.id)
        ).all()
        # Honor the admin-configured TTL — the background reaper uses this too,
        # but fall through here if APScheduler never started (H-3).
        ttl = int(getattr(docker, 'reaper_ttl_seconds', None) or 7200)
        deleted_stacks = set()
        for i in all_trackers:
            if (unix_time(_utcnow()) - int(i.timestamp)) >= ttl:
                if i.stack_id:
                    if i.stack_id not in deleted_stacks:
                        stale_stack_id = i.stack_id
                        stale_chal = i.challenge
                        delete_stack(docker, stale_stack_id)
                        deleted_stacks.add(stale_stack_id)
                        # Mirror reaper.py so an incident reviewer sees why
                        # containers disappeared even when the sweep fires
                        # in the request path (M-7).
                        _audit('reap_stack', challenge=stale_chal,
                               stack_id=stale_stack_id, details='inline-ttl')
                else:
                    stale_iid = i.instance_id
                    stale_chal = i.challenge
                    delete_container(docker, stale_iid)
                    DockerChallengeTracker.query.filter_by(instance_id=stale_iid).delete()
                    db.session.commit()
                    _audit('reap_container', challenge=stale_chal,
                           instance_id=stale_iid, details='inline-ttl')

        # Find existing instance for this challenge
        if is_compose:
            user_hash = hashlib.md5(str(session.id).encode('utf-8')).hexdigest()[:10]
            expected_stack_id = f"compose_{docker_chal.id}_{user_hash}"
            check = DockerChallengeTracker.query.filter_by(stack_id=expected_stack_id).first()
        else:
            check = DockerChallengeTracker.query.filter(
                getattr(DockerChallengeTracker, id_field) == str(session.id),
                DockerChallengeTracker.docker_image == container
            ).first()

        # Stop request — always allowed regardless of cooldown
        # Strict boolean parse so ?stopcontainer=false|0|no is NOT a stop (L-1).
        stop_requested = str(request.args.get('stopcontainer', '')).strip().lower() in ('1', 'true', 'yes')
        if check is not None and stop_requested:
            if check.stack_id:
                stopped_stack = check.stack_id
                delete_stack(docker, check.stack_id)
                _audit('stop', challenge=challenge_name, stack_id=stopped_stack)
            else:
                stopped_id = check.instance_id
                delete_container(docker, check.instance_id)
                DockerChallengeTracker.query.filter_by(instance_id=check.instance_id).delete()
                db.session.commit()
                _audit('stop', challenge=challenge_name, instance_id=stopped_id)
            return {"success": True, "message": "Container stopped"}

        # Per-team start burst cooldown (anti-bot, not anti-abuse). 5 s is enough
        # to stop scripted enumeration without penalising humans. Derived from
        # the most recent tracker row for this team/user so a client can't
        # reset the cooldown by rotating the Flask session cookie (M-2).
        _START_COOLDOWN_S = 5
        now_ts = unix_time(_utcnow())
        latest_ts = db.session.query(
            db.func.max(DockerChallengeTracker.timestamp)
        ).filter(
            getattr(DockerChallengeTracker, id_field) == str(session.id)
        ).scalar()
        if latest_ts is not None and now_ts - int(latest_ts) < _START_COOLDOWN_S:
            return abort(429, "Slow down — wait a few seconds between starting containers.")

        # Cooldown check (5 min) — only blocks revert, not stop
        if check is not None and not (unix_time(_utcnow()) - int(check.timestamp)) >= 300:
            return abort(403, "To prevent abuse, containers can only be reverted after 5 minutes.")

        # Revert (delete old, will create new below)
        elif check is not None:
            if check.stack_id:
                reverted_stack = check.stack_id
                delete_stack(docker, check.stack_id)
                _audit('revert', challenge=challenge_name, stack_id=reverted_stack)
            else:
                reverted_id = check.instance_id
                delete_container(docker, check.instance_id)
                DockerChallengeTracker.query.filter_by(instance_id=check.instance_id).delete()
                db.session.commit()
                _audit('revert', challenge=challenge_name, instance_id=reverted_id)

        # Serialize the duplicate-check + quota-check + insert under a row lock
        # on the DockerConfig row so two concurrent starts from the same team
        # can't both pass and then race at Docker-create time (H-1).
        # SQLite ignores FOR UPDATE but already serializes writes globally;
        # MySQL/Postgres take a real row lock. On acquisition failure we
        # MUST abort — otherwise the check+insert proceeds unlocked and the
        # serialization guarantee that callers rely on silently disappears.
        try:
            db.session.query(DockerConfig).filter_by(id=docker.id).with_for_update().first()
        except Exception:
            traceback.print_exc()
            db.session.rollback()
            return abort(503, "Server busy, try again.")

        # Check for duplicate — only block if this exact challenge already has a running instance
        # (allows different challenges to each have their own container/stack)
        existing = DockerChallengeTracker.query.filter(
            getattr(DockerChallengeTracker, id_field) == str(session.id),
            DockerChallengeTracker.challenge == challenge_name
        ).all()
        if existing:
            db.session.rollback()
            return abort(403, f"A container is already running for this challenge. Please stop it first.")

        # Per-team concurrent-container quota. Counts distinct challenges the user
        # currently has running; adding this new one would push them over.
        quota = _clamp(getattr(docker, 'max_containers_per_team', None), 1, 50, 3)
        active_challenges = {
            row[0] for row in db.session.query(DockerChallengeTracker.challenge).filter(
                getattr(DockerChallengeTracker, id_field) == str(session.id)
            ).distinct().all()
        }
        if challenge_name not in active_challenges and len(active_challenges) >= quota:
            db.session.rollback()
            return abort(429, f"You already have {quota} containers running. Stop one first.")

        portsbl = get_unavailable_ports(docker)
        now = unix_time(_utcnow())
        host = str(docker.hostname).split(':')[0]

        # Build the extra_env dict ONCE per start so single and compose paths
        # use identical derivation. Empty dict when dynamic flags are disabled.
        extra_env = {}
        if getattr(docker_chal, 'dynamic_flag_enabled', False):
            env_name = docker_chal.dynamic_flag_env_name or 'FLAG'
            extra_env[env_name] = _derive_flag(docker_chal, session.id)

        if is_compose:
            # --- Compose stack flow ---
            try:
                result = create_stack(docker, docker_chal.compose_content, session.id, docker_chal.id, portsbl,
                                      docker_chal=docker_chal, extra_env=extra_env)
            except Exception as e:
                # Keep the detailed traceback in server logs, but return a
                # constant message to the player — exception text can include
                # internal host/port, image IDs, and raw Docker API responses
                # (H-13). Audit the failure so operators see it without
                # tailing stderr (O-6).
                traceback.print_exc()
                _audit('start_failed', challenge=challenge_name,
                       details=f"kind=stack:{type(e).__name__}")
                return abort(500, "Failed to create stack. Please contact an admin.")

            for c in result['containers']:
                entry = DockerChallengeTracker(
                    team_id=session.id if is_teams_mode() else None,
                    user_id=session.id if not is_teams_mode() else None,
                    docker_image=c['image'],
                    timestamp=now,
                    revert_time=now + 300,
                    instance_id=c['instance_id'],
                    ports=c['ports'] if c['ports'] else '',
                    host=host,
                    challenge=challenge_name,
                    stack_id=result['stack_id'],
                    network_id=result['network_id'],
                )
                db.session.add(entry)
            db.session.commit()
            _audit('start_stack', challenge=challenge_name, stack_id=result['stack_id'],
                   host=host, details=f"services={len(result['containers'])}")
        else:
            # --- Single container flow (original) ---
            try:
                create = create_container(docker, container, session.id, portsbl,
                                          docker_chal=docker_chal, extra_env=extra_env)
            except Exception as e:
                traceback.print_exc()
                _audit('start_failed', challenge=challenge_name,
                       details=f"kind=single:{type(e).__name__}")
                return abort(500, "Failed to create container. Please contact an admin.")
            ports = json.loads(create[1])['HostConfig']['PortBindings'].values()
            entry = DockerChallengeTracker(
                team_id=session.id if is_teams_mode() else None,
                user_id=session.id if not is_teams_mode() else None,
                docker_image=container,
                timestamp=now,
                revert_time=now + 300,
                instance_id=create[0]['Id'],
                ports=','.join([p[0]['HostPort'] for p in ports]),
                host=host,
                challenge=challenge_name,
            )
            db.session.add(entry)
            db.session.commit()
            _audit('start', challenge=challenge_name, instance_id=create[0]['Id'], host=host)
        return {"success": True}


active_docker_namespace = Namespace("docker", description='Endpoint to retrieve User Docker Image Status')


@active_docker_namespace.route("", methods=['POST', 'GET'])
class DockerStatus(Resource):
    """
	The Purpose of this API is to retrieve a public JSON string of all docker containers
	in use by the current team/user.
	"""

    @authed_only
    @during_ctf_time_only
    @require_verified_emails
    def get(self):
        docker = DockerConfig.query.filter_by(id=1).first()
        if is_teams_mode():
            session = get_current_team()
            tracker = DockerChallengeTracker.query.filter_by(team_id=session.id)
        else:
            session = get_current_user()
            tracker = DockerChallengeTracker.query.filter_by(user_id=session.id)
        data = list()
        seen_stacks = set()
        host = str(docker.hostname).split(':')[0] if docker else ''
        for i in tracker:
            if i.stack_id:
                if i.stack_id in seen_stacks:
                    continue
                seen_stacks.add(i.stack_id)
                # Aggregate all ports from all services in this stack
                stack_entries = DockerChallengeTracker.query.filter_by(stack_id=i.stack_id).all()
                all_ports = []
                for entry in stack_entries:
                    if entry.ports:
                        all_ports.extend([p for p in entry.ports.split(',') if p])
                data.append({
                    'id': i.id,
                    'team_id': i.team_id,
                    'user_id': i.user_id,
                    'docker_image': i.docker_image,
                    'challenge': i.challenge,
                    'timestamp': i.timestamp,
                    'revert_time': i.revert_time,
                    'instance_id': i.instance_id,
                    'ports': all_ports,
                    'host': host,
                    'is_compose': True,
                    'stack_id': i.stack_id,
                })
            else:
                data.append({
                    'id': i.id,
                    'team_id': i.team_id,
                    'user_id': i.user_id,
                    'docker_image': i.docker_image,
                    'challenge': i.challenge,
                    'timestamp': i.timestamp,
                    'revert_time': i.revert_time,
                    'instance_id': i.instance_id,
                    'ports': i.ports.split(',') if i.ports else [],
                    'host': host,
                })
        return {
            'success': True,
            'data': data
        }


docker_namespace = Namespace("docker", description='Endpoint to retrieve dockerstuff')


@docker_namespace.route("", methods=['POST', 'GET'])
class DockerAPI(Resource):
    """
	This is for creating Docker Challenges. The purpose of this API is to populate the Docker Image Select form
	object in the Challenge Creation Screen.
	"""

    @admins_only
    def get(self):
        docker = DockerConfig.query.filter_by(id=1).first()
        images = get_repositories(docker, tags=True, repos=docker.repositories)
        if images:
            data = list()
            for i in images:
                data.append({'name': i})
            return {
                'success': True,
                'data': data
            }
        else:
            return {
                       'success': False,
                       'data': [
                           {
                               'name': 'Error in Docker Config!'
                           }
                       ]
                   }, 400



def _ensure_columns(app):
    """Add new columns to existing tables if they don't exist (simple migration)."""
    with app.app_context():
        from sqlalchemy import inspect, text
        engine = db.engine
        insp = inspect(engine)
        dialect = engine.dialect.name

        def _add_missing(table, additions):
            """additions: dict of column_name -> DDL type fragment."""
            if not insp.has_table(table):
                return
            cols = {c['name'] for c in insp.get_columns(table)}
            with engine.begin() as conn:
                for col, ddl in additions.items():
                    if col in cols:
                        continue
                    try:
                        conn.execute(text(f'ALTER TABLE {table} ADD COLUMN {col} {ddl}'))
                    except Exception:
                        traceback.print_exc()

        # DockerChallengeTracker columns
        _add_missing('docker_challenge_tracker', {
            'stack_id': 'VARCHAR(64)',
            'network_id': 'VARCHAR(128)',
        })

        # DockerChallenge columns
        _add_missing('docker_challenge', {
            'compose_content': 'TEXT',
            'memory_mb': 'INTEGER',
            'cpu_percent': 'INTEGER',
            'pids_limit': 'INTEGER',
            'readonly_rootfs': 'BOOLEAN',
            'network_internal': 'BOOLEAN DEFAULT FALSE',
            'dynamic_flag_enabled': 'BOOLEAN DEFAULT FALSE',
            'dynamic_flag_prefix': 'VARCHAR(64)',
            'dynamic_flag_suffix': 'VARCHAR(16)',
            'dynamic_flag_length': 'INTEGER DEFAULT 32',
            'dynamic_flag_env_name': "VARCHAR(64) DEFAULT 'FLAG'",
        })

        # DockerConfig columns
        _add_missing('docker_config', {
            'port_range_start': 'INTEGER DEFAULT 6000',
            'port_range_end': 'INTEGER DEFAULT 7000',
            'reaper_ttl_seconds': 'INTEGER DEFAULT 7200',
            'max_containers_per_team': 'INTEGER DEFAULT 3',
            'default_memory_mb': 'INTEGER DEFAULT 256',
            'default_cpu_percent': 'INTEGER DEFAULT 50',
            'default_pids_limit': 'INTEGER DEFAULT 256',
            'default_readonly_rootfs': 'BOOLEAN DEFAULT FALSE',
            'reaper_leader_until': 'INTEGER DEFAULT 0',
        })

        # Audit log — add ip / user_agent columns on existing installs (M-4).
        _add_missing('docker_audit_log', {
            'ip': 'VARCHAR(45)',
            'user_agent': 'VARCHAR(256)',
        })

        # Widen cert columns to TEXT so CA bundles / 4096-bit keys aren't truncated.
        # SQLite is dynamically typed and won't apply the change; skip there.
        if insp.has_table('docker_config') and dialect != 'sqlite':
            with engine.begin() as conn:
                try:
                    if dialect == 'mysql' or dialect == 'mariadb':
                        conn.execute(text('ALTER TABLE docker_config MODIFY ca_cert TEXT'))
                        conn.execute(text('ALTER TABLE docker_config MODIFY client_cert TEXT'))
                        conn.execute(text('ALTER TABLE docker_config MODIFY client_key TEXT'))
                    elif dialect == 'postgresql':
                        conn.execute(text('ALTER TABLE docker_config ALTER COLUMN ca_cert TYPE TEXT'))
                        conn.execute(text('ALTER TABLE docker_config ALTER COLUMN client_cert TYPE TEXT'))
                        conn.execute(text('ALTER TABLE docker_config ALTER COLUMN client_key TYPE TEXT'))
                except Exception:
                    traceback.print_exc()


def _register_identity_cleanup_hooks():
    """SQLAlchemy event listeners that tear down a team's or user's live
    Docker resources when the admin deletes the owning row (M-9). Without
    this, the FK-less tracker rows dangle and the real containers persist
    until TTL — invisible to the player and to solve()."""
    from sqlalchemy import event

    def _cleanup_for(id_field, session_id):
        docker_cfg = DockerConfig.query.filter_by(id=1).first()
        if docker_cfg is None:
            return
        rows = DockerChallengeTracker.query.filter(
            getattr(DockerChallengeTracker, id_field) == str(session_id)
        ).all()
        seen_stacks = set()
        for t in rows:
            try:
                if t.stack_id:
                    if t.stack_id in seen_stacks:
                        continue
                    seen_stacks.add(t.stack_id)
                    delete_stack(docker_cfg, t.stack_id)
                else:
                    delete_container(docker_cfg, t.instance_id)
            except Exception:
                traceback.print_exc()
        # delete_stack already wipes tracker rows for that stack; clean the
        # remaining standalone rows here.
        DockerChallengeTracker.query.filter(
            getattr(DockerChallengeTracker, id_field) == str(session_id)
        ).delete(synchronize_session=False)
        _audit(f'{id_field.replace("_id", "")}_delete_cleanup',
               details=f"trackers={len(rows)} stacks={len(seen_stacks)}")

    @event.listens_for(Teams, 'before_delete')
    def _team_before_delete(mapper, connection, target):
        try:
            _cleanup_for('team_id', target.id)
        except Exception:
            traceback.print_exc()

    @event.listens_for(Users, 'before_delete')
    def _user_before_delete(mapper, connection, target):
        try:
            _cleanup_for('user_id', target.id)
        except Exception:
            traceback.print_exc()


def load(app):
    app.db.create_all()
    _ensure_columns(app)
    CHALLENGE_CLASSES['docker'] = DockerChallengeType
    @app.template_filter('datetimeformat')
    def datetimeformat(value, format='%Y-%m-%d %H:%M:%S'):
        return datetime.fromtimestamp(value).strftime(format)
    register_plugin_assets_directory(app, base_path='/plugins/docker_challenges/assets')
    define_docker_admin(app)
    define_docker_status(app)
    define_docker_audit(app)
    CTFd_API_v1.add_namespace(docker_namespace, '/docker')
    CTFd_API_v1.add_namespace(container_namespace, '/container')
    CTFd_API_v1.add_namespace(active_docker_namespace, '/docker_status')
    CTFd_API_v1.add_namespace(kill_container, '/nuke')
    # Identity-cleanup hooks for Teams/Users deletes (M-9).
    try:
        _register_identity_cleanup_hooks()
    except Exception:
        traceback.print_exc()
    # Background reaper — leader-leased so only one gunicorn worker does work.
    try:
        from . import reaper
        reaper.start(app)
    except Exception:
        traceback.print_exc()
