"""Stand-in for the vendored package. The real library code is not included in this fixture."""
__version__ = "6.0.1"


def safe_load(stream):
    raise NotImplementedError("fixture stub")
