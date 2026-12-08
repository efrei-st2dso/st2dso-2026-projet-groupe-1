import time

from botocore.exceptions import BotoCoreError, ClientError

from .app import log_event, storage


def main():
    repo = storage()
    now = int(time.time())
    errors = 0
    count = 0
    for case in repo.due(now):
        try:
            repo.purge(case["case_id"], now)
            count += 1
        except (BotoCoreError, ClientError, RuntimeError):
            errors += 1
            log_event("purge_failed")
    log_event("purge_completed", cases=count, errors=errors)
    return int(errors > 0)


if __name__ == "__main__":
    raise SystemExit(main())
