"""Entry point for the secure-boot laboratory.

Interactive menu:
    python main.py

Run the five security tests and exit:
    python main.py --test
"""

import sys

from src.menu import run_menu
from src.security_tests import run_all_tests


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args in (["--test"], ["test"]):
        results = run_all_tests()
        return 0 if all(item.passed for item in results) else 1
    if args:
        print("Usage: python main.py [--test]")
        return 2
    run_menu()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
