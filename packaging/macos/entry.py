"""What the packaged app runs. Kept to one call so everything else is importable code."""

import multiprocessing

from unlist.desktop import main

if __name__ == "__main__":
    # in a frozen app a multiprocessing child re-runs this file; it must stop here
    multiprocessing.freeze_support()
    main()
