"""Sample GPU and system memory while a stage runs, for the hardware-use part of the benchmark.

    with ResourceSampler() as sampler:
        ...run the model...
    sampler.summary()   # peaks and means over the run

GPU figures come from nvidia-smi and cover the whole card, so they include the desktop and
anything else using it. The "before" figures are taken just before the stage starts, so
peak minus before is what the stage added. Without nvidia-smi the GPU fields are blank.
"""
import shutil
import subprocess
import threading
import time

GPU_QUERY = "memory.used,utilization.gpu,power.draw"
FIELDS = ["gpu_mem_before_mib", "gpu_mem_peak_mib", "gpu_util_mean", "gpu_power_peak_w",
          "ram_used_before_mib", "ram_used_peak_mib"]


def gpu_sample() -> tuple[float, float, float] | None:
    """(memory used MiB, utilization %, power W) for the first GPU, or None."""
    if not shutil.which("nvidia-smi"):
        return None
    try:
        out = subprocess.run(["nvidia-smi", f"--query-gpu={GPU_QUERY}", "--format=csv,noheader,nounits"],
                             capture_output=True, text=True, timeout=5, check=True).stdout
        mem, util, power = (float(v) for v in out.splitlines()[0].split(","))
        return mem, util, power
    except (subprocess.SubprocessError, ValueError, IndexError):
        return None


def ram_used_mib() -> float:
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            key, value = line.split(":", 1)
            info[key] = int(value.split()[0])
    return (info["MemTotal"] - info["MemAvailable"]) / 1024


class ResourceSampler:
    def __init__(self, interval: float = 0.25):
        self.interval = interval
        self.gpu: list[tuple[float, float, float]] = []
        self.ram: list[float] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _sample(self) -> None:
        g = gpu_sample()
        if g:
            self.gpu.append(g)
        self.ram.append(ram_used_mib())

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self._sample()

    def __enter__(self):
        self._sample()
        self.before = (self.gpu[0] if self.gpu else None, self.ram[0])
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join()
        self._sample()

    def summary(self) -> dict:
        gpu_before, ram_before = self.before
        during = self.gpu[1:] or self.gpu
        return {
            "gpu_mem_before_mib": round(gpu_before[0]) if gpu_before else "",
            "gpu_mem_peak_mib": round(max(g[0] for g in self.gpu)) if self.gpu else "",
            "gpu_util_mean": round(sum(g[1] for g in during) / len(during), 1) if during else "",
            "gpu_power_peak_w": round(max(g[2] for g in self.gpu), 1) if self.gpu else "",
            "ram_used_before_mib": round(ram_before),
            "ram_used_peak_mib": round(max(self.ram)),
        }


if __name__ == "__main__":
    with ResourceSampler() as s:
        time.sleep(1)
    print(s.summary())
