"""Find the product and version of each app that uses the network, once per process."""

LIMIT = 16  # Processes read after one sample


def _key(process):
    return process["pid"], process.get("lifetime", process["started"])


class Reader:
    """Choose processes under the engine's lock, then read files without it."""

    def __init__(self, read):
        self._read = read
        self._seen = frozenset()

    def pending(self, sample):
        """Return the processes of connected apps that were not read before."""
        online = {flow["app"] for flow in sample["flows"] if flow.get("peer")}
        running = {_key(process): process for process in sample["processes"]}
        self._seen &= running.keys()
        chosen = [key for key, process in running.items()
                  if key not in self._seen and process["app"] in online][:LIMIT]
        self._seen |= frozenset(chosen)
        return [running[key] for key in chosen]

    def read(self, processes):
        """Return (started, app, product, version) where both are known for certain."""
        found = ((process["started"], process["app"], *self._version(process)) for process in processes)
        return [row for row in found if row[0] > 0 and all(row[2:])]

    def _version(self, process):
        try:
            return self._read(process) or ("", "")
        except (OSError, ValueError):
            return "", ""  # The process ended or its file is not readable.
