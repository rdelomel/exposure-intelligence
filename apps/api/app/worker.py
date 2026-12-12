"""Background worker entry point.

The first implementation will claim queued investigations, run approved source
adapters, persist minimal findings, and expire ephemeral results. Keep processing
separate from the web request lifecycle. No live source integrations are enabled.
"""


def run_once() -> int:
    """Process one batch of eligible jobs. Returns the number processed."""
    return 0


if __name__ == "__main__":
    processed = run_once()
    print(f"Processed {processed} jobs")
