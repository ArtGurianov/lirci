"""Policy-free DAG and explicit same-identity resume."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

from .model import Refused
from .receipt import checkpoint, store_log


def schedule(plan, directory, identity, attempt, backend, source, parallel, previous=None, *,
             observe=None, case_driver=None):
    rows, jobs, pending = {}, {j.id: j for j in plan.jobs}, {j.id for j in plan.jobs}
    if parallel not in {1, 2, 4}:
        raise Refused("PARALLEL_LIMIT")
    checkpoint(directory, identity, attempt, rows, False)

    def save(jid, status, code, ms, evidence=None, reused=None, details=None):
        rows[jid] = {"job": jid, "status": status, "code": code, "elapsed_ms": ms,
                     "log": None if evidence is None else store_log(directory, jid, evidence),
                     "reused_from": reused}
        if case_driver is not None:
            rows[jid]["details"] = case_driver.record(jid, status, details)
        checkpoint(directory, identity, attempt, rows, False)

    with ThreadPoolExecutor(max_workers=parallel) as pool:
        running = {}
        infra_seen = False
        while pending or running:
            made_progress = False
            for jid, job in jobs.items():
                if jid not in pending or not all(dep in rows for dep in job.needs):
                    continue
                refused = (case_driver.disposition(jid, rows) if case_driver is not None else
                           "blocked" if any(rows[dep]["status"] != "pass" for dep in job.needs) else None)
                if refused:
                    pending.remove(jid)
                    save(jid, refused, None, 0)
                    made_progress = True
                elif infra_seen:
                    # No more workload can launch against a VM whose termination we couldn't prove.
                    continue
                elif (previous and previous[1].get(jid, {}).get("status") == "pass"
                      and (case_driver is None or case_driver.can_reuse(job, rows))):
                    pending.remove(jid)
                    details = case_driver.restore(jid) if case_driver is not None else None
                    save(jid, "pass", 0, 0, previous[2][jid], previous[0]["attempt"], details)
                    made_progress = True
                elif len(running) < parallel:
                    pending.remove(jid)
                    if case_driver is None:
                        future = pool.submit(backend.run, job, attempt, source)
                    else:
                        prepared = case_driver.inputs(jid)
                        future = pool.submit(case_driver.execute, job, attempt, prepared)
                    running[future] = jid
                    made_progress = True
            if running and (not made_progress or not pending or len(running) == parallel):
                completed, _ = wait(running, return_when=FIRST_COMPLETED)
                for future in sorted(completed, key=lambda future: running[future]):
                    jid = running.pop(future)
                    status, code, log, ms, *details = future.result()
                    if observe is not None:
                        observe(jid)
                    infra_seen |= status == "infra"
                    save(jid, status, code, ms, log, details=details[0] if details else None)
            elif not running and pending and not made_progress:
                if infra_seen:
                    break
                raise Refused("SCHEDULER_GRAPH_STUCK")
    complete = not pending
    checkpoint(directory, identity, attempt, rows, complete)
    return rows, complete, infra_seen
