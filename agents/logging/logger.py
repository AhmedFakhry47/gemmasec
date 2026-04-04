# Logger for GemmaSec Agent
import datetime
from pathlib import Path


class Logger:
    def __init__(self, log_file="agent.log"):
        # Logging configuration
        self.log_file = Path(log_file)

    def log(self, message):
        """
        Log a message to the log file with a timestamp.

        Args:
            message (str): The message to log.
        """
        timestamp = datetime.datetime.now().isoformat()
        log_entry = f"[{timestamp}] {message}\n"

        # Write to log file
        with self.log_file.open("a") as file:
            file.write(log_entry)

        print(log_entry.strip())

