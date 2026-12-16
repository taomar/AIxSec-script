"""Azure discovery and read-only evidence collection."""

from .azure import CollectionFatalError, LiveAzureCollector
from .transport import AzCli, AzureCliError, AzureHttpClient, AzureRequestError

__all__ = [
    "AzCli",
    "AzureCliError",
    "AzureHttpClient",
    "AzureRequestError",
    "CollectionFatalError",
    "LiveAzureCollector",
]
