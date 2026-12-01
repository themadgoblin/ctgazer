#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Legacy launcher (kept for compatibility with the original bucket-stream).

The implementation now lives in src/ctgazer/ - prefer `uv run ctgazer`
or `uv run python -m ctgazer`.
"""

from ctgazer.core import main

if __name__ == "__main__":
    main()
