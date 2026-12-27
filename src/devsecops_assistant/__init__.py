import sys


def main() -> None:
    # Imported here so that importing the package never requires configuration.
    if sys.argv[1:2] == ["check"]:
        from .check import main as run_check

        raise SystemExit(run_check(sys.argv[2:]))
    from .server import main as run

    run()
