#  Copyright 2026 The Android Open Source Project
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
"""PTS-bot test module."""

from __future__ import annotations

import concurrent.futures
import contextlib
import importlib.resources
import logging
import pathlib
import queue
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Sequence
from typing import Any, ClassVar, cast, override

import grpc
import mmi2grpc as mmi2grpc_pkg
import yaml
from libpts import config_models, ets, installer, runner
from libpts import wine as wine_lib
from mobly import asserts, base_test, records, runtime_test_info, utils
from mobly.controllers import android_device
from mobly.controllers.android_device_lib import adb
from pandora import host_grpc

logger = logging.getLogger(__name__)

# PTS-bot default configs (from Tradefed)
PANDORA_SERVER_PORT = 8999
HCI_ROOTCANAL_PORT_CF = 7300
CONTROL_ROOTCANAL_PORT_CF = 7500
ROOTCANAL_VSOCK_CID = 2
MODEM_SIMULATOR_VSOCK_CID = 2
MODEM_SIMULATOR_VSOCK_PORT = 9600

PTS_INACTIVITY_TIMEOUT = 120.0
PTS_TEST_TIMEOUT = 300.0

WINE_PREFIX = "pts-bot-wine-prefix"
FILE_KEY_PTS_SETUP_PATH = "pts_setup_path"
FILE_KEY_VCREDIST = "vcredist"
FILE_KEY_WINE_PATH = "wine_path"


def get_file_from_user_params(user_params: dict[str, Any] | None, key: str) -> pathlib.Path | None:
    """Gets a file path from user_params ('mh_files', 'files', or root user_params).

    Supports both string values and list of strings (from Mobile Harness/Tradefed).
    """
    if not user_params:
        return None
    files = (user_params.get("mh_files", {}) | user_params.get("files", {})).get(key, [])
    if not files:
        return None
    path = pathlib.Path(files[-1])
    if not path.exists():
        raise FileNotFoundError(f"File for key '{key}' not found: {path}")
    return path


def load_config() -> dict[str, Any]:
    """Load config yaml from embedded PAR package resource pts_config.yaml."""
    with importlib.resources.open_text("pts_bot", "pts_config.yaml") as f:
        return yaml.safe_load(f)


class _PtsBotTestBase(base_test.BaseTestClass):
    """Mobly test class for PTS-bot."""

    dut: android_device.AndroidDevice
    ads: list[android_device.AndroidDevice]
    wine: wine_lib.Wine | None = None
    pts_inst: runner.PTS | None = None
    wine_prefix: pathlib.Path | None = None
    PROFILE: ClassVar[str] = ""
    _PTS_TEST_NAMES: ClassVar[list[str]] = []
    _pandora_proc: subprocess.Popen[bytes] | None = None
    sysprop_configs: Sequence[dict[str, Any]] = ()
    flag_configs: Sequence[dict[str, Any]] = ()

    def __init__(self, configs: Any) -> None:
        super().__init__(configs)
        self.logger = logging.getLogger(__name__)
        self.test_case_context = contextlib.ExitStack()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.ads = []

    def _init_pts(self) -> None:
        if not self.sysprop_configs and not self.flag_configs:
            try:
                config_data = load_config()
                self.sysprop_configs = config_data.get("system_properties", [])
                self.flag_configs = config_data.get("flags", [])
            except Exception as e:
                raise RuntimeError("Failed to parse sysprop_configs/flags from YAML") from e
        if self.wine is not None:
            return

        # Install PTS if needed
        pts_setup = get_file_from_user_params(self.user_params, FILE_KEY_PTS_SETUP_PATH)
        if not pts_setup:
            raise FileNotFoundError(
                "PTS setup file not found. Please specify 'pts_setup' in user_params['files'] or check host path."
            )
        wine_path = get_file_from_user_params(self.user_params, FILE_KEY_WINE_PATH)
        self.wine = setup_pts(
            pts_setup,
            get_file_from_user_params(self.user_params, FILE_KEY_VCREDIST),
            wine_path=wine_path,
        )

        assert self.wine is not None
        self.pts_inst = runner.PTS(self.wine)

        installer.install_server(self.wine)

        # Ensure background Wine PnP and serial device services are completely stable and ready before tests start
        self.logger.info(
            "Synchronizing and stabilizing Wine services before starting PTS server...")
        try:
            self.wine.run_command("wineserver", ["-w"]).wait(timeout=15)
        except Exception as e:
            self.logger.debug("wineserver -w wait exception or timeout: %s", e)

        # Load configs (ICS/IXIT)
        config_data = load_config()
        base_profile = self.PROFILE.split("/")[0]
        self.logger.info("Loading configs for profile %s...", base_profile)
        logger.debug("_init_pts: loading config for %s", base_profile)
        assert self.pts_inst is not None
        pts_config = config_models.PtsConfig.from_dict(config_data)
        self.pts_inst.load_config(pts_config, base_profile)

    def setup_class(self) -> None:
        self.ads = cast(
            list[android_device.AndroidDevice],
            self.register_controller(android_device),
        )
        self.dut = self.ads[0]

        # Enable root on DUT
        self.dut.adb.root()

        # Set btsnoop sysprops
        self.dut.adb.shell("setprop persist.bluetooth.btsnoopdefaultmode full")
        self.dut.adb.shell("setprop persist.bluetooth.btsnoopsize 0xfffffffffffffff")

    def teardown_class(self) -> None:
        if self.wine is not None:
            self.wine.close()

    def setup_test(self) -> None:
        # Escape slashes
        record = self.current_test_info.record
        record.signature = record.signature.replace("/", "_")
        self.current_test_info = runtime_test_info.RuntimeTestInfo(
            test_name=self.current_test_info.name,
            log_path=self.log_path,
            record=record,
        )

        pathlib.Path(self.current_test_info.output_path).mkdir(parents=True, exist_ok=True)
        if self.wine is None:
            self._init_pts()
        self.logger.info("Resetting sandbox and DUT state before test...")
        test_method_name = self.current_test_info.name
        for sysprop_config in self.sysprop_configs:
            cfg_tests = sysprop_config.get("tests", [])
            if not any(test_method_name.startswith(t) or t == "all" for t in cfg_tests):
                continue
            props = sysprop_config.get("system_properties", {})
            for k, v in props.items():
                cur_val = self.dut.adb.getprop(k)
                self.dut.adb.shell(f"setprop {k} '{v}'")
                self.test_case_context.callback(self.dut.adb.shell, f"setprop {k} '{cur_val}'")

        for flag_config in self.flag_configs:
            cfg_tests = flag_config.get("tests", [])
            if not any(test_method_name.startswith(t) or t == "all" for t in cfg_tests):
                continue
            flags = flag_config.get("flags", [])
            for flag in flags:
                self.dut.adb.shell(f"aflags enable -i {flag}")
                self.test_case_context.callback(self.dut.adb.shell, f"aflags unset -i {flag}")

        self._start_pandora_server()

    def teardown_test(self) -> None:
        if self.wine is not None:
            dest_dir = pathlib.Path(self.current_test_info.output_path)
            # Check all possible user profiles for PTS logs
            users_dir = self.wine.drive_c / "users"
            if users_dir.exists():
                for u in users_dir.iterdir():
                    if not u.is_dir():
                        continue
                    log_dir = u / "AppData" / "Roaming" / "Bluetooth_SIG" / "ProfileTuningSuite_6" / "logfiles"
                    if not log_dir.exists():
                        continue
                    for p in log_dir.iterdir():
                        if not p.is_file():
                            continue
                        dest_file = dest_dir / f"pts_{u.name}_{p.name}"
                        shutil.copy(p, dest_file)
                        self.logger.info("Copied PTS log %s to %s", p.name, dest_file)

            # Also check drive_c/pts/bin for any crash/debug logs generated right in the binary directory
            bin_dir = self.wine.drive_c / "pts" / "bin"
            if bin_dir.exists():
                for p in bin_dir.glob("*.log"):
                    dest_file = dest_dir / f"bin_{p.name}"
                    shutil.copy(p, dest_file)
                    self.logger.info("Copied PTS bin log %s to %s", p.name, dest_file)

            # Check root prefix directory for wineboot.log / winedebug.log / any other Wine logs
            if self.wine.prefix.exists():
                for p in self.wine.prefix.glob("*.log"):
                    dest_file = dest_dir / f"prefix_{p.name}"
                    shutil.copy(p, dest_file)
                    self.logger.info("Copied prefix log %s to %s", p.name, dest_file)

        self.logger.info("Closing test case context and resetting IUT helper...")
        self.test_case_context.close()
        self.test_case_context = contextlib.ExitStack()

        if self._pandora_proc is not None:
            utils.stop_standing_subprocess(self._pandora_proc)
            self._pandora_proc = None

        with contextlib.suppress(adb.Error):
            self.dut.adb.pull(
                ["/data/misc/bluetooth/logs/btsnoop_hci.log", self.current_test_info.output_path])
        self.dut.services.create_output_excerpts_all(self.current_test_info)

        # Rename all files with test name prefix, or Tradefed may flat them.
        output_dir = pathlib.Path(self.current_test_info.output_path)
        if output_dir.exists():
            test_name = self.current_test_info.name
            prefix = f"{test_name.replace('/', '_')}_"
            for p in list(output_dir.glob("**/*")):
                if p.is_file() and not p.name.startswith(prefix):
                    p.rename(p.with_name(f"{prefix}{p.name}"))
        self.temp_dir = tempfile.TemporaryDirectory()

    def _start_pandora_server(self) -> None:
        cmd = "am instrument --no-hidden-api-checks -w com.android.pandora/.Main"
        adb_cmd = [adb.ADB]
        if self.dut.adb.serial:
            adb_cmd += ["-s", self.dut.adb.serial]
        adb_cmd += ["shell", cmd]
        self.logger.info("Starting Pandora Server instrumentation: %s", cmd)
        self._pandora_proc = utils.start_standing_subprocess(adb_cmd, shell=False)
        out_queue: queue.Queue[str | None] = queue.Queue()

        def read_output() -> None:
            assert self._pandora_proc is not None
            assert self._pandora_proc.stdout is not None
            for line in iter(self._pandora_proc.stdout.readline, b""):
                out_queue.put(line.decode("utf-8", errors="replace").strip())
            out_queue.put(None)

        threading.Thread(target=read_output, daemon=True, name="PandoraReader").start()

        timeout = 30.0

        def wait_for_ready() -> None:
            while True:
                line = out_queue.get()
                if line is None:
                    raise RuntimeError(
                        "Unexpected EOF when waiting for Pandora Server READY message.")
                if line.startswith("INSTRUMENTATION_RESULT:") or line.startswith(
                        "INSTRUMENTATION_CODE:"):
                    raise RuntimeError(
                        f"Pandora Server instrumentation terminated unexpectedly: {line}")
                self.logger.debug("Pandora instrumentation output: %s", line)
                if line == "READY":
                    self.logger.info("Pandora Server is READY.")
                    break

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(wait_for_ready)
            try:
                future.result(timeout=timeout)
            except concurrent.futures.TimeoutError as e:
                raise RuntimeError(
                    f"Timed out after {timeout} seconds waiting for Pandora Server READY message."
                ) from e

    def pre_run(self) -> None:
        self._init_pts()
        self.generate_tests(test_logic=self.run_pts_bot_test,
                            name_func=str,
                            arg_sets=((test_name,) for test_name in self._PTS_TEST_NAMES))

    @override
    def _assert_valid_test_name(self, test_name: str) -> None:
        pass

    @override
    def _exec_one_test_with_retry(self, test_name: str, test_method: Any, max_count: int) -> None:
        """Executes one test with retry, merging results into a single record for Tradefed."""

        def should_retry(record: records.TestResultRecord) -> bool:
            return record.result in [
                records.TestResultEnums.TEST_RESULT_FAIL,
                records.TestResultEnums.TEST_RESULT_ERROR,
            ]

        original_summary_writer = self.summary_writer
        original_results = self.results

        class _NullSummaryWriter:

            def dump(self, *args: Any, **kwargs: Any) -> None:
                pass

        last_record: records.TestResultRecord | None = None
        attempt_count = 0

        try:
            for attempt in range(max_count):
                attempt_count = attempt + 1
                is_last_attempt = attempt_count == max_count

                self.results = records.TestResult()
                self.summary_writer = _NullSummaryWriter()

                record = records.TestResultRecord(test_name, self.TAG)
                last_record = cast(records.TestResultRecord,
                                   self.exec_one_test(test_name, test_method, record))

                if not should_retry(last_record):
                    break

                if not is_last_attempt:
                    self.logger.warning(
                        "Test '%s' failed on attempt %d/%d. Retrying...",
                        test_name,
                        attempt_count,
                        max_count,
                    )
        finally:
            self.summary_writer = original_summary_writer
            self.results = original_results

        if last_record is not None:
            if attempt_count > 1:
                self.logger.info(
                    "Test '%s' completed after %d attempts with final result: %s",
                    test_name,
                    attempt_count,
                    last_record.result,
                )
            self.results.add_record(last_record)
            self.summary_writer.dump(last_record.to_dict(), records.TestSummaryEntryType.RECORD)

    @base_test.retry(2)
    def run_pts_bot_test(self, test_name: str) -> None:
        host_pandora_port = self.dut.adb.forward(["tcp:0",
                                                  f"tcp:{PANDORA_SERVER_PORT}"]).strip().decode()
        self.test_case_context.callback(self.dut.adb.forward,
                                        ["--remove", f"tcp:{host_pandora_port}"])
        self.logger.info("Forwarded Pandora Server to host port: %s", host_pandora_port)

        port_offset = int(self.dut.adb.getprop("ro.boot.wifi_mac_prefix")) - 5554

        def forward_vsock(vsock_cid: int, port: int) -> int:
            host_port = int(self.dut.adb.forward([
                "tcp:0",
                (f"vsock:{vsock_cid}:{port}"),
            ]))
            self.test_case_context.callback(self.dut.adb.forward, ["--remove", f"tcp:{host_port}"])
            return host_port

        host_hci_port = forward_vsock(ROOTCANAL_VSOCK_CID, HCI_ROOTCANAL_PORT_CF + port_offset)
        self.logger.info("Forwarded Rootcanal HCI to host port: %s", host_hci_port)
        host_control_port = forward_vsock(ROOTCANAL_VSOCK_CID,
                                          CONTROL_ROOTCANAL_PORT_CF + port_offset)
        self.logger.info("Forwarded Rootcanal Control to host port: %s", host_control_port)
        host_modem_port = forward_vsock(MODEM_SIMULATOR_VSOCK_CID,
                                        MODEM_SIMULATOR_VSOCK_PORT + port_offset)
        self.logger.info("Forwarded Modem Simulator to host port: %s", host_modem_port)

        iut_helper = mmi2grpc_pkg.IUT(
            test_name,
            [str(host_pandora_port),
             str(host_control_port),
             str(host_modem_port)],
        )
        self.logger.info("Fetching IUT local Bluetooth address...")
        iut_addr_str = ""
        with grpc.insecure_channel(f"localhost:{host_pandora_port}") as channel:
            try:
                grpc.channel_ready_future(channel).result(timeout=30)
                host_stub = host_grpc.Host(channel)
                resp = host_stub.ReadLocalAddress()
                iut_addr_str = ":".join(f"{b:02X}" for b in resp.address)
                self.logger.info("IUT Bluetooth Address: %s", iut_addr_str)
            except Exception as e:  # pylint: disable=broad-exception-caught
                asserts.fail("Failed to connect to Pandora Server on port"
                             f" {host_pandora_port}: {e}")

        self.logger.info("Entering IUT helper context (FactoryReset)...")
        self.test_case_context.enter_context(iut_helper)

        def interact_callback(
            pts_addr: bytes,
            profile: str,
            test: str,
            interaction: str,
            description: str,
            style: str,
        ) -> str:
            try:
                return iut_helper.interact(
                    pts_address=pts_addr,
                    profile=profile.split("/")[0],
                    test=test,
                    interaction=interaction,
                    description=description,
                    style=style,
                )
            except Exception:
                self.logger.exception("interact_callback error")
                return "Cancel"

        base_profile = self.PROFILE.split("/")[0]
        assert self.pts_inst is not None
        profile_runner = self.pts_inst.profile(base_profile)

        audio_out = str(
            self.user_params.get("audio_output_path") or
            pathlib.Path(self.temp_dir.name, "pts_audio.wav"))
        btsnoop_path = pathlib.Path(self.current_test_info.output_path) / "pts_hci.log"
        btsnoop_file = self.test_case_context.enter_context(open(btsnoop_path, "wb"))

        test_timeout = float(self.user_params.get("pts_test_timeout", PTS_TEST_TIMEOUT))
        inactivity_timeout = int(
            self.user_params.get("pts_inactivity_timeout", PTS_INACTIVITY_TIMEOUT))

        def execute_test() -> None:
            profile_runner.run_test(
                test_case=test_name,
                iut_addr=iut_addr_str,
                hci_port=host_hci_port,
                interact_fn=interact_callback,
                audio_output_path=audio_out,
                inactivity_timeout=inactivity_timeout,
                btsnoop_file=btsnoop_file,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(execute_test)
            try:
                future.result(timeout=test_timeout)
            except concurrent.futures.TimeoutError:
                self.logger.error("Test %s timed out after %ds", test_name, test_timeout)
                asserts.fail(f"Test {test_name} timed out after {test_timeout}s")


def setup_pts(
    pts_setup: pathlib.Path,
    vcredist_path: pathlib.Path | None = None,
    wine_path: pathlib.Path | None = None,
) -> wine_lib.Wine:
    wine_prefix = pathlib.Path(
        tempfile.gettempdir()) / WINE_PREFIX / installer.get_pts_setup_version(pts_setup)
    wine = wine_lib.Wine(wine_prefix, wine_path=wine_path)

    if installer.is_pts_installation_needed(wine):
        logger.info("Installing PTS to bootstrap prefix from %s...", pts_setup)
        installer.install_pts(wine, pts_setup, vcredist_path)
    return wine


def bootstrap_and_make_test_classes(user_params: dict[str, Any]) -> list[type[_PtsBotTestBase]]:
    logger.info("Bootstrapping PTS to register tests (user_params_keys=%s)...",
                list(user_params.keys()))

    # 1. Check or create temp wine prefix
    pts_setup = get_file_from_user_params(user_params, FILE_KEY_PTS_SETUP_PATH)
    if not pts_setup:
        logger.error("Bootstrap failed: no pts_setup provided")
        return []

    wine_path = get_file_from_user_params(user_params, FILE_KEY_WINE_PATH)
    wine = setup_pts(
        pts_setup,
        get_file_from_user_params(user_params, FILE_KEY_VCREDIST),
        wine_path=wine_path,
    )

    drive_c = wine.drive_c
    pts_dir = drive_c / installer.PTS_PATH

    # Discover profiles from ETS files
    ets_dir = pts_dir / "bin" / "Bluetooth" / "Ets"
    if not ets_dir.exists():
        logger.error("Bootstrap failed: ETS directory not found at %s", ets_dir)
        return []

    targeted_profile_prefix = str(user_params.get("profile", ""))
    if not targeted_profile_prefix.endswith("/"):
        targeted_profile_prefix += "/"

    discovered_profiles = dict[str, str]()
    for xml_path in ets_dir.glob("*.xml"):
        base_profile = xml_path.stem
        ets_inst = ets.Ets(base_profile, drive_c)
        for tc in ets_inst.get_all_testcases():
            if not tc.name.startswith(targeted_profile_prefix):
                continue
            parts = tc.name.split("/")
            logger.debug("Bootstrap: discovered test case %s for profile %s", tc.name, base_profile)
            if len(parts) >= 2:
                profile = f"{parts[0]}/{parts[1]}"
            discovered_profiles[profile] = base_profile

    logger.info("Bootstrap: discovered %s profiles: %s", len(discovered_profiles),
                list(discovered_profiles.keys()))

    # 4. Load config and get tests
    config_data = load_config()
    pts_config = config_models.PtsConfig.from_dict(config_data)
    logger.info("Bootstrap: loaded PTS config successfully")

    test_classes = []
    for profile, base_profile in discovered_profiles.items():
        pts_inst = runner.PTS(wine=None, drive_c=drive_c)
        pts_inst.load_config(pts_config, base_profile)
        profile_inst = pts_inst.profile(base_profile)
        tests = profile_inst.get_tests(profile)
        logger.info("Bootstrap: found %s tests for %s", len(tests), profile)
        if not tests:
            # Skip empty groups
            continue
        test_cls = cast(
            type[_PtsBotTestBase],
            type(profile, (_PtsBotTestBase,), {
                "PROFILE": profile,
                "_PTS_TEST_NAMES": sorted(tests),
            }))
        test_classes.append(test_cls)
    return test_classes
