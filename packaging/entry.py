"""PyInstaller entry point for aegis.exe. Keep it a one-liner: all behaviour lives in aegis.cli.main."""

from aegis.cli.main import run

if __name__ == "__main__":
    run()
