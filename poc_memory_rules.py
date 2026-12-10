#!/usr/bin/env python3
import sys
from pathlib import Path


if __name__ == "__main__":
    # Isolated mode omits the repository root from the import path.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from final.poc_memory_rules import main

    raise SystemExit(main())
