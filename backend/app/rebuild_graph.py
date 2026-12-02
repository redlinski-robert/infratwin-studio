"""Compatibility entrypoint for `python -m app.rebuild_graph`."""
from app.workers.rebuild_graph import main

__all__ = ["main"]

if __name__ == "__main__":
    main()
