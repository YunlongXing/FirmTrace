"""Binwalk integration for firmware extraction."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import shutil
import subprocess
from typing import Dict, List, Optional


@dataclass(frozen=True)
class BinwalkResult:
    available: bool
    attempted: bool
    success: bool
    output_dir: Path
    stdout: str = ""
    stderr: str = ""
    returncode: Optional[int] = None
    failure_reason: Optional[str] = None
    tool_versions: Dict[str, str] = field(default_factory=dict)


class BinwalkExtractor:
    """Run binwalk recursively when the tool is available."""

    def __init__(self, executable: str = "binwalk", timeout: int = 900) -> None:
        self.executable = executable
        self.timeout = timeout

    def extract(self, firmware_path: Path, output_dir: Path) -> BinwalkResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        binary = shutil.which(self.executable)
        if not binary:
            return BinwalkResult(
                available=False,
                attempted=False,
                success=False,
                output_dir=output_dir,
                failure_reason="binwalk unavailable",
            )

        command = [binary, "-Me", "--directory", str(output_dir), str(firmware_path)]
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            return BinwalkResult(
                available=True,
                attempted=True,
                success=False,
                output_dir=output_dir,
                stdout=exc.stdout or "",
                stderr=exc.stderr or "",
                failure_reason=f"binwalk timed out after {self.timeout}s",
                tool_versions={"binwalk": self.version()},
            )
        except OSError as exc:
            return BinwalkResult(
                available=True,
                attempted=True,
                success=False,
                output_dir=output_dir,
                failure_reason=f"binwalk execution failed: {exc}",
                tool_versions={"binwalk": self.version()},
            )

        return BinwalkResult(
            available=True,
            attempted=True,
            success=completed.returncode == 0,
            output_dir=output_dir,
            stdout=completed.stdout,
            stderr=completed.stderr,
            returncode=completed.returncode,
            failure_reason=None
            if completed.returncode == 0
            else f"binwalk exited with code {completed.returncode}",
            tool_versions={"binwalk": self.version()},
        )

    def scan(self, firmware_path: Path, output_dir: Path) -> BinwalkResult:
        """Run a non-extracting binwalk signature scan."""

        output_dir.mkdir(parents=True, exist_ok=True)
        binary = shutil.which(self.executable)
        if not binary:
            return BinwalkResult(
                available=False,
                attempted=False,
                success=False,
                output_dir=output_dir,
                failure_reason="binwalk unavailable",
            )

        command = [binary, str(firmware_path)]
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            return BinwalkResult(
                available=True,
                attempted=True,
                success=False,
                output_dir=output_dir,
                stdout=exc.stdout or "",
                stderr=exc.stderr or "",
                failure_reason=f"binwalk signature scan timed out after {self.timeout}s",
                tool_versions={"binwalk": self.version()},
            )
        except OSError as exc:
            return BinwalkResult(
                available=True,
                attempted=True,
                success=False,
                output_dir=output_dir,
                failure_reason=f"binwalk signature scan failed: {exc}",
                tool_versions={"binwalk": self.version()},
            )

        return BinwalkResult(
            available=True,
            attempted=True,
            success=completed.returncode == 0,
            output_dir=output_dir,
            stdout=completed.stdout,
            stderr=completed.stderr,
            returncode=completed.returncode,
            failure_reason=None
            if completed.returncode == 0
            else f"binwalk signature scan exited with code {completed.returncode}",
            tool_versions={"binwalk": self.version()},
        )

    def version(self) -> str:
        binary = shutil.which(self.executable)
        if not binary:
            return "unavailable"
        try:
            completed = subprocess.run(
                [binary, "--version"],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError):
            return "unknown"
        text = (completed.stdout or completed.stderr).strip()
        return text.splitlines()[0] if text else "unknown"
