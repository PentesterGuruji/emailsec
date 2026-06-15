"""Allow running the package as `python -m emailsec`."""

import sys

from emailsec.cli import main

if __name__ == "__main__":
    sys.exit(main())
