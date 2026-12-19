"""MK MG — edge mail gateway."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("mkmg")
except PackageNotFoundError:  # running from a source tree without install
    __version__ = "0.0.0+src"
