#!/usr/bin/env python3
#
# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""A robust clang-tidy runner that queries Ninja for build rules.

This script replaces fragile parsing of Android.bp and Soong Go files by
querying the Ninja build graph directly. It scans the intermediates directory
for compiled object files, maps them to tidy targets, and queries Ninja for
the exact clang-tidy command lines Soong would use.
"""

import argparse
import logging
import concurrent.futures
import hashlib
import json
import math
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Set, Tuple

# Colors
RED = "[91m"
GREEN = "[92m"
YELLOW = "[1;33;1m"
RESET = "[0m"


class ColoredFormatter(logging.Formatter):

    def format(self, record):
        color = RED if record.levelno >= logging.ERROR else (
            YELLOW if record.levelno >= logging.WARNING else "")
        prefix = f"{color}{record.levelname}:{RESET} " if record.levelno > logging.INFO else ""
        return f"{prefix}{record.getMessage()}"


def setup_logging():
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler()
    handler.setFormatter(ColoredFormatter())
    logger.addHandler(handler)


from tidy import DEFAULT_MODULES  # type: ignore


@dataclass
class TidyJob:
    file: str
    tidy_file: str
    tidy_args: List[str]
    compiler_args: List[str]


@dataclass
class TidyResult:
    file: str
    success: bool
    stdout: Optional[str]
    stderr: Optional[str]
    fixes_file: Optional[pathlib.Path]
    has_compiler_error: bool
    error: Optional[str] = None


class Env:
    """Centralized environment configuration for the Android build system."""

    build_top: pathlib.Path = None  # type: ignore
    target_product: str = None  # type: ignore
    product_out: pathlib.Path = None  # type: ignore
    tidy_binary: str = None  # type: ignore
    apply_binary: str = None  # type: ignore

    @staticmethod
    def __find_prebuilt_tool(tool_name: str, build_top: pathlib.Path) -> str:
        paths = sorted((build_top / "prebuilts/clang/host/linux-x86").glob(f"*/bin/{tool_name}"))
        return str(paths[-1]) if paths else tool_name

    @classmethod
    def setup(cls):
        """Validates environment variables and resolves build tool paths."""
        if cls.build_top is not None:
            return  # Already initialized

        try:
            cls.build_top = pathlib.Path(os.environ["ANDROID_BUILD_TOP"]).resolve()
            cls.target_product = os.environ["TARGET_PRODUCT"]
            cls.product_out = pathlib.Path(os.environ["ANDROID_PRODUCT_OUT"]).resolve()
        except KeyError as e:
            logging.error(f"Environment variable {e} not set. Please run envsetup.sh and lunch.")
            sys.exit(-1)

        cls.tidy_binary = Env.__find_prebuilt_tool("clang-tidy", cls.build_top)
        cls.apply_binary = Env.__find_prebuilt_tool("clang-apply-replacements", cls.build_top)


def get_module_to_paths_map(modules: List[str]) -> Dict[str, List[str]]:
    module_info_path = Env.product_out / "module-info.json"
    if not module_info_path.exists():
        return {}

    try:
        module_info = json.loads(module_info_path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}

    result = {}
    for module in modules:
        if module in module_info:
            result[module] = module_info[module].get("path", [])
        else:
            module_clean = module.removesuffix("-tidy")
            if module_clean in module_info:
                result[module] = module_info[module_clean].get("path", [])
    return result


def build_modules(modules: List[str]):
    logging.info(f"Building modules to generate headers and object files: {', '.join(modules)}")
    environ = os.environ.copy()
    environ["SOONG_GEN_COMPDB"] = "1"
    cmd = ["m", "-k"] + modules + ["module-info"]
    result = subprocess.run(cmd, cwd=Env.build_top, env=environ)
    if result.returncode != 0:
        logging.warning("Some build targets failed. Proceeding to tidy anyway...")


def get_module_intermediates_dir(module: str, module_paths: List[str]) -> Optional[pathlib.Path]:
    module_clean = module.removesuffix("-tidy")
    if module_paths:
        # Construct path: out/soong/.intermediates/path/to/module/module_name
        path = module_paths[0]
        intermediates_dir = (Env.build_top / "out" / "soong" / ".intermediates" / path /
                             module_clean)
        if intermediates_dir.exists():
            return intermediates_dir

    # Fallback: glob search under .intermediates
    intermediates_root = Env.build_top / "out" / "soong" / ".intermediates"
    if intermediates_root.exists():
        logging.warning(f"Module path not resolved for {module}, scanning .intermediates...")
        matches = list(intermediates_root.glob(f"**/{module_clean}"))
        if matches:
            return matches[0]

    return None


def select_best_variant(variants: List[str]) -> Optional[str]:

    def score(v: str) -> int:
        s = 100 * v.startswith("android_") + 50 * v.startswith("linux_glibc_")
        s += 10 * ("_asan" not in v) + 5 * ("_cfi" not in v) + 2 * ("_lto" not in v)
        s -= 20 * ("_apex" in v) + 30 * ("_fuzzer" in v) + 10 * ("_test" in v)
        return s

    if not variants:
        return None
    return max(variants, key=score)


def scan_tidy_targets(modules: List[str], module_to_paths: Dict[str, List[str]],
                      valid_targets: Set[str]) -> Dict[str, str]:
    """Scans the intermediates directory for object files and maps them to tidy targets.

    Returns:
        A dictionary mapping the tidy target path (relative to build top) to its source key.
    """
    tidy_targets = {}  # tidy_target_path -> source_key

    for module in modules:
        paths = (module_to_paths.get(module) or module_to_paths.get(module.removesuffix("-tidy")) or
                 [])
        intermediates_dir = get_module_intermediates_dir(module, paths)
        if not intermediates_dir:
            logging.warning(
                f"Intermediates directory not found for module {module}. Make sure it is built.")
            continue

        # Find all .o files
        o_files = list(intermediates_dir.glob("**/*.o"))

        # Group by source key (path under obj/ without extension)
        # Structure: .../module_name/variant/obj/source_path.o
        # We want to group variants of the same source file.
        groups: Dict[str, List[Tuple[str, str]]] = ({})  # source_key -> [(tidy_path, variant)]

        for o_file in o_files:
            try:
                # Find "obj/" in the parts
                parts = o_file.parts
                obj_idx = parts.index("obj")

                # Variant is the directory before "obj"
                variant = parts[obj_idx - 1]

                # Source path is everything after "obj"
                source_parts = parts[obj_idx + 1:]
                source_key = "/".join(source_parts)
                # Remove extension (.o or .d.o etc)
                source_key = re.sub(r"\.o$", "", source_key)

                tidy_path = o_file.with_suffix(".tidy")
                # Make relative to build top
                tidy_path_rel = tidy_path.relative_to(Env.build_top)
                tidy_path_rel_str = str(tidy_path_rel)

                # Filter against valid targets if filter is available
                if valid_targets and tidy_path_rel_str not in valid_targets:
                    continue

                groups.setdefault(source_key, []).append((tidy_path_rel_str, variant))
            except ValueError:
                # "obj" not in parts, skip
                continue

        # Select the best variant for each source file
        for source_key, variants in groups.items():
            # max() with key that returns Optional[str] upsets mypy, so we sort instead
            variants.sort(key=lambda x: select_best_variant([x[1]]) or "")
            best_tidy_path, _ = variants[-1]
            tidy_targets[best_tidy_path] = source_key

    return tidy_targets


def get_ninja_file() -> pathlib.Path:
    out_dir = Env.build_top / "out"
    # Prefer combined-$TARGET_PRODUCT.ninja
    ninja_file = out_dir / f"combined-{Env.target_product}.ninja"
    if ninja_file.exists():
        return ninja_file
    # Fallback to build-$TARGET_PRODUCT.ninja
    ninja_file = out_dir / f"build-{Env.target_product}.ninja"
    if ninja_file.exists():
        return ninja_file

    logging.error(f"Ninja build file for product '{Env.target_product}' not found in out/.")
    logging.error("Please use --build option")
    sys.exit(-1)


def load_valid_tidy_targets(ninja_file: pathlib.Path) -> Set[str]:
    """Queries Ninja for all targets and returns a set of valid .tidy targets."""
    cache_file = Env.product_out / "tidy_valid_targets.cache"

    if cache_file.exists() and cache_file.stat().st_mtime > ninja_file.stat().st_mtime:
        logging.info(f"Loading valid tidy targets from cache: {cache_file}")
        try:
            return set(cache_file.read_text().splitlines())
        except OSError as e:
            logging.warning(f"Failed to read cache file {cache_file}: {e}. Querying Ninja...")

    logging.info("Querying Ninja for valid tidy targets (this may take a while)...")
    cmd = [
        "prebuilts/build-tools/linux-x86/bin/ninja",
        "-f",
        str(ninja_file),
        "-t",
        "targets",
        "all",
    ]
    result = subprocess.run(cmd, cwd=Env.build_top, capture_output=True, text=True)
    if result.returncode != 0:
        logging.warning("ninja -t targets failed, proceeding without target validation.")
        return set()

    targets = {
        line.split(":")[0].strip() for line in result.stdout.splitlines() if ".tidy:" in line
    }

    try:
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text("\n".join(targets))
    except OSError as e:
        logging.warning(f"Failed to write cache file {cache_file}: {e}")

    return targets


def check_manifest_stale(ninja_file: pathlib.Path, module_paths: List[str]) -> bool:
    """Checks if any Android.bp file is newer than the Ninja build manifest."""
    if not ninja_file.exists():
        return True
    ninja_mtime = ninja_file.stat().st_mtime

    for path in module_paths:
        bp_path = Env.build_top / path / "Android.bp"
        if bp_path.exists() and bp_path.stat().st_mtime > ninja_mtime:
            return True

    # Also check the main Bluetooth Android.bp
    bt_root_bp = Env.build_top / "packages/modules/Bluetooth/Android.bp"
    if bt_root_bp.exists() and bt_root_bp.stat().st_mtime > ninja_mtime:
        return True

    return False


def query_ninja_commands(ninja_file: pathlib.Path, tidy_targets: List[str]) -> List[str]:
    """Queries Ninja for the commands of the specified targets in a single invocation."""
    if not tidy_targets:
        return []

    logging.info(f"Querying Ninja for {len(tidy_targets)} tidy commands...")
    start_time = time.time()

    cmd = [
        "prebuilts/build-tools/linux-x86/bin/ninja",
        "-f",
        str(ninja_file),
        "-t",
        "commands",
    ] + tidy_targets

    # This can output a lot of text, we must capture it safely
    result = subprocess.run(cmd, cwd=Env.build_top, capture_output=True, text=True)
    if result.returncode != 0:
        logging.error(f"Error querying Ninja: {result.stderr}")
        sys.exit(-1)

    logging.info(f"Ninja query completed in {time.time() - start_time:.2f}s")
    return result.stdout.splitlines()


def parse_tidy_commands(commands_output: List[str], selected_targets: Set[str]) -> List[TidyJob]:
    """Parses Ninja commands output and filters for clang-tidy commands we selected."""
    tidy_jobs = []

    for line in commands_output:
        if "clang-tidy.sh" not in line and "clang-tidy" not in line:
            continue

        # Parse environment variables at the beginning of the command
        # e.g., CLANG_CMD=clang++ TIDY_FILE=out/.../file.tidy prebuilts/.../clang-tidy.sh ...
        # We want to match TIDY_FILE to see if it is in our selected targets.
        match = re.search(r"\bTIDY_FILE=(\S+)", line)
        if not match:
            continue
        tidy_file = match.group(1)

        if tidy_file not in selected_targets:
            continue

        # Parse the command line arguments
        try:
            # shlex.split handles quotes and env vars correctly
            args = shlex.split(line)
        except ValueError:
            continue

        # Find clang-tidy.sh or clang-tidy and double dash separator
        tidy_idx = next(
            (i for i, arg in enumerate(args) if arg.endswith(("clang-tidy.sh", "clang-tidy"))), -1)
        if tidy_idx == -1 or "--" not in args:
            continue
        double_dash_idx = args.index("--")

        # Extract arguments
        # The first arg after clang-tidy.sh is the source file
        src_file = args[tidy_idx + 1]
        tidy_args = args[tidy_idx + 2:double_dash_idx]
        compiler_args = args[double_dash_idx + 1:]

        tidy_jobs.append(
            TidyJob(
                file=src_file,
                tidy_file=tidy_file,
                tidy_args=tidy_args,
                compiler_args=compiler_args,
            ))

    return tidy_jobs


def _build_tidy_command(job: TidyJob, temp_dir: pathlib.Path,
                        fixes_file: pathlib.Path) -> List[str]:
    return [Env.tidy_binary, job.file, f"-p={temp_dir}", f"-export-fixes={fixes_file}"] + \
           [a for a in job.tidy_args if not a.startswith(("-export-fixes", "-p="))] + \
           ["--"] + job.compiler_args


def run_tidy_job(job: TidyJob, temp_dir: pathlib.Path) -> TidyResult:
    file_path = job.file
    file_hash = hashlib.md5(file_path.encode("utf-8")).hexdigest()
    fixes_file = temp_dir / f"{file_hash}.yaml"
    cmd = _build_tidy_command(job, temp_dir, fixes_file)

    try:
        result = subprocess.run(cmd, cwd=Env.build_top, capture_output=True, text=True)
        success = result.returncode == 0
        output = (result.stdout or "") + (result.stderr or "")
        has_compiler_error = "clang-diagnostic-error" in output

        fixes_file_path = None
        if fixes_file.exists():
            if has_compiler_error:
                fixes_file.unlink(missing_ok=True)
            else:
                fixes_file_path = fixes_file

        return TidyResult(
            file=file_path,
            success=success and not has_compiler_error,
            stdout=result.stdout,
            stderr=result.stderr,
            fixes_file=fixes_file_path,
            has_compiler_error=has_compiler_error,
        )
    except Exception as e:
        return TidyResult(
            file=file_path,
            success=False,
            stdout=None,
            stderr=None,
            fixes_file=None,
            has_compiler_error=False,
            error=str(e),
        )


def append_to_log(log_path: pathlib.Path, result: TidyResult):
    if not (result.stdout or result.stderr or result.error):
        return

    with log_path.open("a", encoding="utf-8") as f:
        f.write(f"=== File: {result.file} ===\n")
        if result.error:
            f.write(f"Execution Error: {result.error}\n")
        if result.stdout:
            f.write(f"--- Stdout ---\n{result.stdout}")
        if result.stderr:
            f.write(f"--- Stderr ---\n{result.stderr}")
        f.write("\n")


def apply_fixes(temp_dir: pathlib.Path):
    cmd: List[Any] = [
        Env.apply_binary,
        "-ignore-insert-conflict",
        temp_dir,
    ]
    result = subprocess.run(cmd, cwd=Env.build_top, check=False)
    if result.returncode != 0:
        logging.warning("Failed to apply some fixes.")


def has_unfixable_diagnostics(yaml_path: pathlib.Path) -> bool:
    if not yaml_path.exists():
        return False
    content = yaml_path.read_text(errors="ignore")
    return "Replacements:" not in content or content.count("ReplacementText:") == 0


def _prepare_tidy_jobs(modules: List[str], build: bool) -> List[TidyJob]:
    if build:
        build_modules(modules)

    module_to_paths = get_module_to_paths_map(modules)
    if not module_to_paths and not build:
        logging.warning("Could not load module-info.json. Scanning filesystem instead...")

    ninja_file = get_ninja_file()

    all_module_paths = []
    for paths in module_to_paths.values():
        all_module_paths.extend(paths)
    if check_manifest_stale(ninja_file, all_module_paths):
        logging.warning("Android.bp files have been modified since the last build.")
        logging.warning(
            "The Ninja build manifest is stale. Tidy checks configuration might be outdated.")
        logging.warning(
            "Please run with --build or execute 'm nothing' to regenerate the manifest.")

    logging.info("Loading valid tidy targets from Ninja...")
    valid_tidy_targets = load_valid_tidy_targets(ninja_file)
    if valid_tidy_targets:
        logging.info(f"Loaded {len(valid_tidy_targets)} valid tidy targets from Ninja.")
    else:
        logging.warning("Could not load valid tidy targets from Ninja. Proceeding without filter.")

    logging.info("Scanning intermediates for object files...")
    tidy_targets_map = scan_tidy_targets(modules, module_to_paths, valid_tidy_targets)
    if not tidy_targets_map:
        logging.error("No compiled files found for the specified modules.")
        logging.error("Please run with --build to compile them first.")
        sys.exit(0)

    logging.info(f"Found {len(tidy_targets_map)} unique source files to tidy.")

    tidy_targets = list(tidy_targets_map.keys())
    commands_output = query_ninja_commands(ninja_file, tidy_targets)

    tidy_jobs = parse_tidy_commands(commands_output, set(tidy_targets))
    logging.info(f"Resolved {len(tidy_jobs)} tidy jobs from Ninja.")

    if not tidy_jobs:
        logging.warning("No tidy jobs could be resolved. Make sure the targets are built.")
        sys.exit(0)

    return tidy_jobs


def _print_diagnostics(r: TidyResult):
    if r.has_compiler_error:
        logging.error("  Compiler Error detected. Fixes discarded.")

    combined_output = ""
    if r.error:
        combined_output += str(r.error) + "\n"
    if r.stdout:
        combined_output += r.stdout
    if r.stderr:
        if combined_output:
            combined_output += "\n--- Summary/Stderr ---\n"
        combined_output += r.stderr

    if combined_output:
        lines = combined_output.splitlines()
        logging.error("  Diagnostics:")
        for line in lines[:10]:
            logging.error(f"    {line}")
        if len(lines) > 10:
            logging.error(f"    ... truncated {len(lines) - 10} lines ...")


def has_findings(result: TidyResult) -> bool:
    output = (result.stdout or "") + (result.stderr or "")
    return bool(re.search(r":\d+:\d+: (warning|error):", output))


def _execute_jobs_parallel(
    tidy_jobs: List[TidyJob],
    temp_dir: pathlib.Path,
    jobs: int,
    tidy_log_path: pathlib.Path,
) -> List[TidyResult]:
    results = []
    total_files = len(tidy_jobs)

    state = {'percent': 0, 'completed': 0, 'running_file': None, 'done': False}
    print_lock = threading.Lock()

    def print_loop():
        while not state['done']:
            prefix = f"[{state['percent']:3d}% {state['completed']}/{total_files}]"

            grad_str = ""
            if state['running_file']:
                running_str = f" Running: {state['running_file']}"
                offset = time.time() * 5
                res = []
                for i, char in enumerate(running_str):
                    if char.isspace():
                        res.append(char)
                        continue
                    val = (math.sin(0.1 * i - offset) + 1) / 2
                    r = int(val * 255)
                    g = int(val * 255)
                    b = int(128 + val * 127)
                    res.append(f"\x1b[38;2;{r};{g};{b}m{char}")
                grad_str = "".join(res) + "\x1b[0m"

            with print_lock:
                if not state['done']:
                    print(f"\r\x1B[K{prefix}{grad_str}", end="", flush=True)
            time.sleep(0.05)

    printer_thread = threading.Thread(target=print_loop, daemon=True)
    printer_thread.start()

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        future_to_job = {executor.submit(run_tidy_job, job, temp_dir): job for job in tidy_jobs}

        for future in concurrent.futures.as_completed(future_to_job):
            job = future_to_job[future]
            file_path = job.file

            try:
                r = future.result()
            except Exception as e:
                r = TidyResult(
                    file=file_path,
                    success=False,
                    stdout=None,
                    stderr=None,
                    fixes_file=None,
                    has_compiler_error=False,
                    error=str(e),
                )

            results.append(r)
            if r.success and not has_findings(r):
                write_timestamp_file(job)

            state['completed'] += 1
            state['percent'] = int((state['completed'] / total_files) * 100)
            state['running_file'] = pathlib.Path(file_path).name

            if not r.success:
                progress_str = f"[{state['percent']:3d}% {state['completed']:d}/{total_files:d}]"
                file_name = pathlib.Path(r.file).name
                with print_lock:
                    print(f"\r\x1B[K{progress_str} {RED}[FAIL] {file_name}{RESET}")
                    _print_diagnostics(r)

            append_to_log(tidy_log_path, r)

    state['done'] = True
    printer_thread.join()
    print("\r\x1B[K", end="")
    return results


def _handle_results_and_fixes(results: List[TidyResult], fix: bool, temp_dir: pathlib.Path):
    errors_left = False
    for r in results:
        if not r.success:
            if not fix:
                errors_left = True
            else:
                fixes_file = r.fixes_file
                if not fixes_file or has_unfixable_diagnostics(fixes_file):
                    errors_left = True

    if fix:
        temp_path = temp_dir
        yaml_files = list(temp_dir.glob("*.yaml"))
        if yaml_files:
            logging.info("Applying fixes...")
            apply_fixes(temp_dir)
        else:
            logging.info("No fixes to apply.")

    shutil.rmtree(temp_dir)

    if errors_left:
        logging.error("There are still errors left that require manual fixing.")
        logging.error("Please check tidy.log for details.")
        sys.exit(1)
    else:
        print(f"{GREEN}\u2714  Tidy successfully completed with no errors.{RESET}")


def parse_d_file(d_file_path: pathlib.Path) -> Set[str]:
    if not d_file_path.exists():
        return set()

    dependencies = set()
    content = d_file_path.read_text(errors="ignore")
    content = content.replace("\\\n", " ")
    content = content.replace("\\\r\n", " ")

    colon_idx = content.find(":")
    if colon_idx == -1:
        return set()

    dep_part = content[colon_idx + 1:]
    for dep in dep_part.split():
        dep = dep.strip()
        if dep:
            dependencies.add(dep)

    return dependencies


def get_timestamp_path(tidy_file: str) -> pathlib.Path:
    clean_path = re.sub(r"^out/", "", tidy_file)
    return Env.product_out / "tidy_timestamps" / clean_path


def write_timestamp_file(job: TidyJob):
    timestamp_path = get_timestamp_path(job.tidy_file)
    try:
        timestamp_path.parent.mkdir(parents=True, exist_ok=True)
        config = {"tidy_args": job.tidy_args, "compiler_args": job.compiler_args}
        timestamp_path.write_text(json.dumps(config, indent=2))
    except OSError as e:
        logging.warning(f"Failed to write timestamp file {timestamp_path}: {e}")


def is_job_dirty_timestamp(job: TidyJob) -> bool:
    timestamp_path = get_timestamp_path(job.tidy_file)
    if not timestamp_path.exists():
        return True

    # Check if command changed
    try:
        stored_config = json.loads(timestamp_path.read_text())
        if stored_config.get("tidy_args") != job.tidy_args or stored_config.get(
                "compiler_args") != job.compiler_args:
            logging.info(f"Job {job.file} is dirty because tidy command changed")
            return True
    except (json.JSONDecodeError, OSError) as e:
        logging.debug(f"Failed to read/parse timestamp file {timestamp_path}, assuming dirty: {e}")
        return True

    tidy_mtime = timestamp_path.stat().st_mtime

    # Check source file
    src_path = Env.build_top / job.file
    if not src_path.exists():
        return True
    if src_path.stat().st_mtime > tidy_mtime:
        return True

    # Check header dependencies
    tidy_path = Env.build_top / job.tidy_file
    d_file_path = tidy_path.with_suffix(".o.d")
    if not d_file_path.exists():
        d_file_path = tidy_path.with_suffix(".d")

    if not d_file_path.exists():
        logging.debug(f"Dependency file not found for {job.file}, assuming dirty")
        return True

    deps = parse_d_file(d_file_path)
    for dep in deps:
        dep_path = Env.build_top / dep
        if dep_path.exists() and dep_path.stat().st_mtime > tidy_mtime:
            logging.debug(f"Job {job.file} is dirty because dep {dep} is newer than timestamp file")
            return True

    return False


def filter_timestamp_jobs(tidy_jobs: List[TidyJob]) -> List[TidyJob]:
    return [job for job in tidy_jobs if is_job_dirty_timestamp(job)]


def run(fix: bool, build: bool, modules: List[str], jobs: int, all_files: bool = False):
    Env.setup()
    if not modules:
        modules = DEFAULT_MODULES

    tidy_jobs = _prepare_tidy_jobs(modules, build)

    if not all_files:
        logging.info("Filtering jobs to only modified files...")
        original_count = len(tidy_jobs)
        tidy_jobs = filter_timestamp_jobs(tidy_jobs)
        logging.info(f"Filtered {original_count} jobs to {len(tidy_jobs)} modified jobs.")
        if not tidy_jobs:
            logging.info("No modified files to tidy.")
            sys.exit(0)

    temp_dir = pathlib.Path(tempfile.mkdtemp(prefix="tidy_ninja_"))
    dummy_compdb = [{
        "directory": str(Env.build_top),
        "command": "true",
        "file": job.file
    } for job in tidy_jobs]
    (temp_dir / "compile_commands.json").write_text(json.dumps(dummy_compdb))

    if not jobs:
        jobs = os.cpu_count() or 1
    logging.info(f"Running clang-tidy with ThreadPoolExecutor (max {jobs} jobs)...")

    # Sort jobs by file size descending (Longest Processing Time first) to minimize makespan
    tidy_jobs.sort(
        key=lambda job: (Env.build_top / job.file).stat().st_size
        if (Env.build_top / job.file).exists() else 0,
        reverse=True,
    )

    tidy_log_path = pathlib.Path("tidy.log")
    tidy_log_path.write_text("--- Clang-Tidy (Ninja) Run Started ---\n")

    try:
        results = _execute_jobs_parallel(tidy_jobs, temp_dir, jobs, tidy_log_path)
    except KeyboardInterrupt:
        logging.error("Interrupt received. Terminating running jobs...")
        logging.error("Tidy run cancelled by user.")
        shutil.rmtree(temp_dir)
        sys.exit(130)

    _handle_results_and_fixes(results, fix, temp_dir)


def main():
    setup_logging()
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fix", action="store_true", help="Apply automatic fixes")
    parser.add_argument(
        "--build",
        action="store_true",
        help="Build modules before tidying to generate headers/object files",
    )
    parser.add_argument("-j", "--jobs", type=int, help="Number of parallel jobs")
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run tidy on all files (default is to run only on modified files)",
    )
    parser.add_argument("modules", metavar="MODULE", nargs="*", type=str, help="Modules to test")

    args = parser.parse_args()

    run(
        fix=args.fix,
        build=args.build,
        modules=args.modules,
        jobs=args.jobs,
        all_files=args.all,
    )


if __name__ == "__main__":
    main()
