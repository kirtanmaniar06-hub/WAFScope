"""WAFScope | Module entry point | Run the unified CLI with python -m wafscope."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
