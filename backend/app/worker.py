"""Compatibility entrypoint for `python -m app.worker`."""
from app.workers.graph_worker import main, process_one

__all__ = ["main", "process_one"]

if __name__ == "__main__":
    main()
