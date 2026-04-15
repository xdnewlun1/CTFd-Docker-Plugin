"""Background reaper for Docker challenge containers.

Runs once per minute inside the Flask app. Only one worker at a time does work,
enforced via a DB-persisted leader lease on DockerConfig.reaper_leader_until.
This avoids advisory-lock dialect differences (SQLite lacks them) and means
the lease survives a worker crash — whoever sees an expired lease takes over.

No external input reaches the reaper; it only consults docker_config and its
own tracker rows. The only outbound action is calls to the Docker API that
the plugin already performs on the request path.
"""

import traceback
from datetime import datetime, timezone


def _utcnow():
    # Tiny shim (see __init__._utcnow for rationale). Duplicated here so the
    # reaper module doesn't have to import from the plugin root at import time.
    return datetime.now(timezone.utc).replace(tzinfo=None)

_scheduler = None


def _reaper_audit(db, DockerAuditLog, action, challenge=None, instance_id=None, stack_id=None):
    """Write a reaper-origin audit row. Failure is swallowed so a broken
    audit table can't stop the reaper from doing its job."""
    try:
        from CTFd.utils.dates import unix_time as _unix_time
        row = DockerAuditLog(
            timestamp=_unix_time(_utcnow()),
            actor_user_id=None,
            actor_team_id=None,
            action=str(action)[:32],
            challenge=(str(challenge)[:256] if challenge else None),
            instance_id=(str(instance_id)[:128] if instance_id else None),
            stack_id=(str(stack_id)[:64] if stack_id else None),
            details='reaper',
        )
        db.session.add(row)
        db.session.commit()
    except Exception:
        traceback.print_exc()
        try:
            db.session.rollback()
        except Exception:
            pass


def start(app):
    """Idempotently start the BackgroundScheduler tied to this Flask app.
    Safe to call from load() even if the plugin is reloaded."""
    global _scheduler
    if _scheduler is not None:
        return
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
    except ImportError:
        # APScheduler missing — plugin still works, just without auto-reap.
        app.logger.warning("docker_challenges: apscheduler not installed; "
                           "auto-reaper disabled.")
        return

    sched = BackgroundScheduler(daemon=True)
    sched.add_job(lambda: _tick(app), 'interval', seconds=60,
                  max_instances=1, coalesce=True, id='docker_challenges_reaper')
    sched.start()
    _scheduler = sched


def _tick(app):
    """One reaper pass. Claims the leader lease and reaps expired trackers."""
    with app.app_context():
        # Imports are local so this module doesn't create an import cycle at
        # load() time (plugin's __init__ imports this module).
        from . import (
            DockerConfig, DockerChallengeTracker, DockerAuditLog,
            delete_container, delete_stack,
        )
        from CTFd.models import db
        from CTFd.utils.dates import unix_time

        docker = DockerConfig.query.filter_by(id=1).first()
        if docker is None:
            return

        now_ts = unix_time(_utcnow())
        ttl = int(docker.reaper_ttl_seconds or 7200)

        # --- Leader lease: claim for 90 s if current lease expired ---
        lease_until = int(docker.reaper_leader_until or 0)
        if lease_until > now_ts:
            return  # someone else is leader
        # UPDATE ... WHERE reaper_leader_until = <prior> is an atomic CAS. If two
        # workers race here, only the first commit wins; the other sees 0 rows
        # updated and backs off.
        new_lease = now_ts + 90
        rows = db.session.query(DockerConfig).filter(
            DockerConfig.id == docker.id,
            DockerConfig.reaper_leader_until == lease_until,
        ).update({'reaper_leader_until': new_lease}, synchronize_session=False)
        db.session.commit()
        if rows == 0:
            return  # lost the race

        # --- Reap expired trackers ---
        try:
            cutoff = now_ts - ttl
            stale = DockerChallengeTracker.query.filter(
                DockerChallengeTracker.timestamp < cutoff
            ).all()
            seen_stacks = set()
            reaped_containers = 0
            reaped_stacks = 0
            for entry in stale:
                stack_id_for_discard = None
                try:
                    if entry.stack_id:
                        if entry.stack_id in seen_stacks:
                            continue
                        # Record the stack as "attempted" by adding it to the
                        # seen set; but track it separately so we can discard
                        # it on failure — otherwise a partial delete_stack()
                        # leaves orphan tracker rows locked out for the rest
                        # of this tick (H-9).
                        stack_id_for_discard = entry.stack_id
                        seen_stacks.add(entry.stack_id)
                        stack_id = entry.stack_id
                        challenge_name = entry.challenge
                        delete_stack(docker, stack_id)
                        _reaper_audit(db, DockerAuditLog,
                                      action='reap_stack',
                                      challenge=challenge_name, stack_id=stack_id)
                        reaped_stacks += 1
                    else:
                        instance_id = entry.instance_id
                        challenge_name = entry.challenge
                        delete_container(docker, instance_id)
                        DockerChallengeTracker.query.filter_by(
                            instance_id=instance_id
                        ).delete()
                        db.session.commit()
                        _reaper_audit(db, DockerAuditLog,
                                      action='reap_container',
                                      challenge=challenge_name, instance_id=instance_id)
                        reaped_containers += 1
                except Exception:
                    traceback.print_exc()
                    db.session.rollback()
                    # Let subsequent tracker rows for the same stack retry
                    # within this tick. A transient Docker API failure
                    # shouldn't wedge the rest of the stack until a worker
                    # restart clears the in-memory set.
                    if stack_id_for_discard is not None:
                        seen_stacks.discard(stack_id_for_discard)
            # Always heartbeat so an idle CTF isn't indistinguishable from a
            # crashed scheduler. lease_until surfaces the DB-persisted lease
            # the leader is holding so external probes can compute liveness
            # age (O-1).
            app.logger.info(
                "docker_challenges reaper tick: stale=%d reaped_stacks=%d "
                "reaped_containers=%d lease_until=%d",
                len(stale), reaped_stacks, reaped_containers, new_lease,
            )
        except Exception:
            traceback.print_exc()
            db.session.rollback()
