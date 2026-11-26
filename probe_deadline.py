import math
import signal
import threading


class ProbeDeadlineExceeded(BaseException):
    """Separate from socket errors so probes cannot accidentally swallow it."""
    pass


def run_with_deadline(seconds, function, *arguments):
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("Deadline must be a finite positive number.")

    if threading.current_thread() is not threading.main_thread():
        raise RuntimeError("This deadline helper requires the main thread.")

    if not hasattr(signal, "setitimer"):
        raise RuntimeError("This deadline helper requires Unix/Linux.")

    previous_timer = signal.getitimer(signal.ITIMER_REAL)
    if previous_timer != (0.0, 0.0):
        raise RuntimeError("Another real-time alarm is active; refusing to replace it.")

    previous_handler = signal.getsignal(signal.SIGALRM)

    def expired(signum, frame):
        raise ProbeDeadlineExceeded(
            f"Probe exceeded its {seconds:g}-second total deadline."
        )

    signal.signal(signal.SIGALRM, expired)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        return function(*arguments)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
