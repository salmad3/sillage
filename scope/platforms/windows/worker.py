"""The isolated reader receives bytes, never a filename or a history path."""

import json
import sys


def main():
    from packet import MAX_INPUT, CaptureError, analyze

    try:
        result = analyze(sys.stdin.buffer.read(MAX_INPUT + 1))
    except CaptureError as error:
        result = {"error": str(error)}
    print(json.dumps(result, separators=(",", ":"), ensure_ascii=True, allow_nan=False))


if __name__ == "__main__":
    main()
