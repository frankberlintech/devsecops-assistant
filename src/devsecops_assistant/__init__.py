def main() -> None:
    # Imported here so that importing the package never requires configuration.
    from .server import main as run

    run()
