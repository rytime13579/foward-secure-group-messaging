"""Run a bounded cleanup batch against the configured attachment bucket."""

import argparse

from sqlalchemy.exc import SQLAlchemyError

from Server.core.database import get_session_factory
from Server.services.attachments import cleanup_batch
from Server.services.media_storage import MediaStorageError, get_media_storage


class Options(argparse.Namespace):
    batch_size: int = 100


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    _ = parser.add_argument("--batch-size", type=int, default=100, choices=range(1, 1001), metavar="1..1000")
    args = Options()
    _ = parser.parse_args(namespace=args)
    try:
        storage = get_media_storage()
        if storage is None:
            print("Attachment cleanup skipped because media storage is disabled")
            return 0
        with get_session_factory()() as db:
            deleted, failed = cleanup_batch(db, storage, args.batch_size)
    except (SQLAlchemyError, MediaStorageError, ValueError):
        print("Attachment cleanup could not finish")
        return 1
    print(f"Attachment cleanup removed {deleted} upload(s), with {failed} queued for retry")
    return int(failed > 0)


if __name__ == "__main__":
    raise SystemExit(main())
