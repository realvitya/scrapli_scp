"""scrapli_scp.asyncssh.fortinet_fortios"""
import asyncio
import os
import re
import shutil
import textwrap
from contextlib import AsyncExitStack
from io import TextIOBase
from pathlib import Path
from typing import Any, Optional, Union, Callable, TextIO

from aiofiles.tempfile import TemporaryDirectory
from scrapli_community.fortinet.fortios.async_driver import AsyncFortinetFortiOSDriver

from scrapli_scp.asyncscp.base import AsyncSCPFeature, FileTransferResult
from scrapli_scp.logging import logger


async def _finish_before_cancelling(awaitable):
    """Let resource-owning work finish before propagating cancellation."""
    task = asyncio.ensure_future(awaitable)
    cancelled = False
    try:
        while True:
            try:
                return await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled = True
                if task.done():
                    return task.result()
    finally:
        if cancelled:
            raise asyncio.CancelledError


class AsyncSCPFortiOS(AsyncSCPFeature):
    def __init__(self, *args: Any, **kwargs: Any):
        self._transfer_lock = asyncio.Lock()
        self._need_scp_config: bool = False
        self._scp_to_apply = textwrap.dedent("""\
            config system global
                set admin-scp enable
            end
        """).splitlines()
        self._scp_to_clean = textwrap.dedent("""\
            config system global
                unset admin-scp
            end
        """).splitlines()
        self.conn: AsyncFortinetFortiOSDriver
        super().__init__(*args, **kwargs)

    async def file_transfer(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def _get_file_check_result(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def check_file_exists(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def _get_file_list(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def check_file_checksum(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def _get_file_checksum(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def check_file_size(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def _get_file_size(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def check_device_file(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def _get_device_fs(self):
        raise NotImplementedError("Not valid for FortiOS. Please use get_config, put_config, put_image!")

    async def _ensure_scp_capability(self, force: Optional[bool] = False) -> Union[bool, None]:
        """
        Algorithm based on:
        https://community.fortinet.com/t5/FortiGate/Technical-Tip-How-to-download-a-FortiGate-configuration-file-and/ta-p/197125
        https://fortihelp.blogspot.com/2018/12/scp-config-backup-config-restore-and.html
        https://community.fortinet.com/t5/FortiGate/Technical-Tip-Backing-Up-the-FortiGate-configuration-file-via/ta-p/367088

        Args:
            force (Optional[bool]): If True, forces the SCP configuration even if it's already
                enabled. Defaults to False.

        Returns:
            Union[bool, None]: Returns True if the SCP capability was successfully ensured, False
                if the operation failed or wasn't allowed due to insufficient permissions and
                force=False. Returns None if no configuration changes are needed.
        """
        result = None
        if force is None:  # prevent checking
            return result

        # intended configuration:
        #
        # config system global
        #     set admin-scp enable
        # end

        await self.conn.context("global")  # change to global context if in multi-VDOM mode

        output = await self.conn.send_command("get system global | grep admin-scp")
        self._need_scp_config = bool(re.search(r"admin-scp\s*:\s*disable", output.result))

        # would need configuration, but do we want it?
        if not force and self._need_scp_config:
            result = False
            return result

        logger.debug("Checking SCP capability")
        # check admin rights after 7.4.4
        # https://community.fortinet.com/t5/FortiGate/Technical-Tip-Backing-Up-the-FortiGate-configuration-file-via/ta-p/367088
        output = await self.conn.send_command("get system status | grep ^Version:")

        output_check = await self.conn.send_command(f"get system admin list | grep {self.conn.auth_username}")
        # [user]    ssh     mgmt:1.1.1.1:22    root  [ADMINPROF]   2.2.2.2:49058     2026-01-30 07:53:51
        match = re.search(r"\S+\s+\S+\s+\S+\s+\S+\s+(?P<admin_prof>\S+)", output_check.result)
        admin_prof = match.group("admin_prof")
        logger.debug("Admin profile detected: %s", admin_prof)
        if admin_prof != "super_admin":  # no need to check anything more
            logger.warning(
                "Backup is not full backup, it may not contain all the information and may not be "
                "restorable! Please use user with super_admin profile to get full backup!"
            )
            match = re.search(r"Version: \S+ v(?P<version>\d+\.\d+\.\d+)", output.result)
            version = match.group("version")
            major, minor, patch = (int(x) for x in version.split("."))
            logger.debug("FortiOS version detected: %s", version)
            if (major, minor, patch) >= (7, 4, 4):
                logger.debug("FortiOS version >= 7.4.4 detected, checking admin SCP rights")
                if admin_prof in ("super_admin_readonly", "admin_no_access"):
                    logger.error("user '%s' does not have SCP rights!", self.conn.auth_username)
                    result = False
                    return result
                else:
                    output_prof = await self.conn.send_command(f"show sys accprofile {admin_prof} | grep 'set admin' -B5")
                    match = re.search(r"(?s)config sysgrp-permission.*\sset admin (?P<right>\S+)", output_prof.result)
                    if not match or (match and match.group("right") != "read-write"):
                        logger.error("user '%s' does not have SCP rights!", self.conn.auth_username)
                        result = False
                        return result

        # apply SCP enablement
        output_apply = await self.conn.send_commands(self._scp_to_apply)

        if output_apply.failed:
            # commands did not succeed
            result = False
            # try to revert
            await self.conn.send_commands(self._scp_to_clean)
        else:
            # device reconfigured for scp
            result = True

        return result

    async def _cleanup_after_transfer(self) -> None:
        # we assume that _scp_to_clean was populated by a previously called _ensure_scp_capability
        if not self._need_scp_config:
            return
        await self.conn.context("global")  # change to global context if in multi-VDOM mode
        await self.conn.send_commands(self._scp_to_clean)

    async def get_config(self,
                         filename: Union[str, TextIO] = "",
                         overwrite: bool = False,
                         force_scp_config: bool = False,
                         cleanup: bool = True,
                         progress_handler: Optional[Callable] = None,
                         prevent_timeout: Optional[float] = None,
                         sys_config: bool = True,
                         ) -> FileTransferResult:
        """Download configuration from firewall

        Args:
            filename: output filename or writable text stream (TextIOWrapper or StringIO).
                      Streams receive UTF-8 decoded text at the current position and remain open.
                      Uses an anonymous memory file on Linux when memfd_create is available,
                      otherwise a temporary file. A failed memory download is retried once
                      using a temporary file. Storage is released afterward.
            overwrite: If set to `True`, will overwrite the existing file. Ignored for streams.
            force_scp_config: If set to `True`, SCP function will be enabled in the device configuration before transfer.
                              If set to `False`, SCP functionality will be checked but won't
                              configure the device.
                              If set to `None`, capability won't be checked.
            cleanup: If set to True, call the cleanup procedure to restore configuration if it was
                     altered
            progress_handler: function to call by file copy (used by asyncssh.scp function).
                              For streams, the destination path is the internal download path.
            prevent_timeout: interval in seconds when we send an empty command to keep the SSH channel
                             up, 0 to turn it off, default is the same as `timeout_ops`
            sys_config (bool): Get system config which requires local admin user. Remote users can only get limited
                               backup

        Returns:
            (FileTransferResult): Result of transfer

        Notes:
            No checksum nor destination space check is performed!
            Transfers on the same driver serialize device setup and cleanup.
            Cancellation waits for active file operations and cleanup to finish.
        """
        if isinstance(filename, TextIOBase):
            memfd_create = getattr(os, "memfd_create", None)
            for use_memory in (True, False):
                if use_memory and memfd_create is None:
                    continue
                stack = AsyncExitStack()
                try:
                    try:
                        if use_memory:
                            fd = memfd_create("scrapli-scp")
                            stack.callback(os.close, fd)
                            destination = f"/proc/self/fd/{fd}"
                        else:
                            directory = await _finish_before_cancelling(
                                stack.enter_async_context(TemporaryDirectory(prefix="scrapli-scp-"))
                            )
                            destination = str(Path(directory) / "config.conf")

                        received = False

                        def track_progress(src, dst, copied, total):
                            nonlocal received
                            received = copied == total
                            if progress_handler:
                                progress_handler(src, dst, copied, total)

                        result = await self.get_config(
                            filename=destination,
                            overwrite=True,
                            force_scp_config=force_scp_config,
                            cleanup=cleanup,
                            progress_handler=track_progress,
                            prevent_timeout=prevent_timeout,
                            sys_config=sys_config,
                        )
                        # An anonymous memory file exists even when SCP sends no file.
                        result.transferred = result.transferred and received
                    except OSError:
                        if not use_memory:
                            raise
                        result = FileTransferResult(False, False, False)

                    if use_memory and not result.transferred:
                        logger.debug("Memory-backed download failed; retrying with a temporary file")
                        continue
                    if result.transferred:
                        def copy_config():
                            with open(destination, "r", encoding="utf-8", newline="") as source:
                                shutil.copyfileobj(source, filename, length=128000)
                            filename.flush()

                        await _finish_before_cancelling(
                            asyncio.get_running_loop().run_in_executor(None, copy_config)
                        )
                    return result
                finally:
                    await _finish_before_cancelling(stack.aclose())

        async with self._transfer_lock:
            result = FileTransferResult(False, False, False)
            setup = asyncio.create_task(self._ensure_scp_capability(force=force_scp_config))
            try:
                scp_capability = await _finish_before_cancelling(setup)
                if scp_capability is False:
                    logger.error("SCP feature is not enabled on device!")
                    return result

                if not filename:
                    filename = self.conn.host + ".conf"

                if not overwrite and Path(filename).exists():
                    logger.warning("'%s' file will NOT be overwritten!", filename)
                    result.exists = True
                    return result

                logger.debug("getting config to '%s'", filename)
                transfer = asyncio.create_task(self._async_file_transfer(
                    "get",
                    "sys_config" if sys_config else "fgt-config",
                    filename,
                    progress_handler=progress_handler,
                    prevent_timeout=prevent_timeout,
                    block_size=128000,
                ))
                try:
                    transferred = await asyncio.shield(transfer)
                except asyncio.CancelledError:
                    transfer.cancel()
                    await _finish_before_cancelling(transfer)
                    raise
                if Path(filename).is_file():
                    result.transferred = transferred
                    result.exists = True
                    logger.debug("'%s' file written", filename)
                else:
                    logger.warning("'%s' file not created! Check user rights or use sys_config = False!", filename)
                return result
            finally:
                if cleanup and not setup.cancelled() and setup.exception() is None and setup.result():
                    await _finish_before_cancelling(self._cleanup_after_transfer())

    @staticmethod
    async def _stage_upload(stack: AsyncExitStack, data: bytes) -> str:
        """Write data to an anonymous memory file (Linux) or a temporary file and return its path."""
        loop = asyncio.get_running_loop()
        memfd_create = getattr(os, "memfd_create", None)
        if memfd_create is not None:
            try:
                fd = memfd_create("scrapli-scp")
                stack.callback(os.close, fd)
                path = f"/proc/self/fd/{fd}"
                await _finish_before_cancelling(loop.run_in_executor(None, Path(path).write_bytes, data))
                return path
            except OSError:
                logger.debug("Memory-backed staging failed; using a temporary file")
        directory = await _finish_before_cancelling(
            stack.enter_async_context(TemporaryDirectory(prefix="scrapli-scp-"))
        )
        path = str(Path(directory) / "config.conf")
        await _finish_before_cancelling(loop.run_in_executor(None, Path(path).write_bytes, data))
        return path

    async def put_config(self,
                         filename: Union[str, TextIO],
                         force_scp_config: bool = False,
                         cleanup: bool = True,
                         progress_handler: Optional[Callable] = None,
                         prevent_timeout: Optional[float] = None,
                         ) -> FileTransferResult:
        """Upload (restore) configuration to the firewall

        The configuration is copied to the special `fgt-restore-config` file. FortiOS applies it
        and REBOOTS immediately after a successful upload, so the connection will drop.

        Args:
            filename: configuration file path or readable text stream (StringIO or TextIOWrapper).
                      Streams are read from the current position and encoded as UTF-8 into an
                      anonymous memory file on Linux when memfd_create is available, otherwise a
                      temporary file. Storage is released afterward.
            force_scp_config: If set to `True`, SCP function will be enabled in the device configuration before transfer.
                              If set to `False`, SCP functionality will be checked but won't
                              configure the device.
                              If set to `None`, capability won't be checked.
            cleanup: If set to True, restore the SCP setting when the upload did not succeed. After a
                     successful upload the uploaded configuration is in effect, so nothing is restored.
            progress_handler: function to call by file copy (used by asyncssh.scp function).
                              For streams, the source path is the internal staging path.
            prevent_timeout: interval in seconds when we send an empty command to keep the SSH channel
                             up, 0 to turn it off, default is the same as `timeout_ops`

        Returns:
            (FileTransferResult): Result of transfer. `verified` is always False since the device
                                  reboots before the result could be checked.

        Notes:
            Missing or empty configuration is not uploaded.
            Transfers on the same driver serialize device setup and cleanup.
            Cancellation waits for active file operations and cleanup to finish.
        """
        if isinstance(filename, TextIOBase):
            config = await _finish_before_cancelling(
                asyncio.get_running_loop().run_in_executor(None, filename.read)
            )
            stack = AsyncExitStack()
            try:
                source = await self._stage_upload(stack, config.encode("utf-8"))
                return await self.put_config(
                    filename=source,
                    force_scp_config=force_scp_config,
                    cleanup=cleanup,
                    progress_handler=progress_handler,
                    prevent_timeout=prevent_timeout,
                )
            finally:
                await _finish_before_cancelling(stack.aclose())

        result = await self._put_file(
            filename,
            "fgt-restore-config",
            reboots=True,
            force_scp_config=force_scp_config,
            cleanup=cleanup,
            progress_handler=progress_handler,
            prevent_timeout=prevent_timeout,
        )
        if result.transferred:
            logger.info("Configuration uploaded, device is rebooting")
        return result

    async def put_image(self,
                        filename: Union[str, "os.PathLike[str]"],
                        secondary: bool = False,
                        force_scp_config: bool = False,
                        cleanup: bool = True,
                        progress_handler: Optional[Callable] = None,
                        prevent_timeout: Optional[float] = None,
                        ) -> FileTransferResult:
        """Upload a firmware image to the firewall

        Primary partition (default): the image is copied to `fgt-image`. FortiOS installs it and
        REBOOTS immediately after a successful upload, so the connection will drop.

        Secondary partition: the image is copied to `fgt-secondary-image` and stored in the
        non-active partition without reboot. Use `execute set-next-reboot secondary` to boot it.

        Args:
            filename: firmware image file path (e.g. FGT_xxx-v7-buildNNNN-FORTINET.out).
                      Streams are not accepted.
            secondary: If set to `True`, upload to the secondary (non-active) partition instead of
                       the primary one.
            force_scp_config: If set to `True`, SCP function will be enabled in the device configuration before transfer.
                              If set to `False`, SCP functionality will be checked but won't
                              configure the device.
                              If set to `None`, capability won't be checked.
            cleanup: If set to True, restore the SCP setting after the transfer. After a successful
                     upload to the primary partition the device reboots, so nothing is restored.
            progress_handler: function to call by file copy (used by asyncssh.scp function).
            prevent_timeout: interval in seconds when we send an empty command to keep the SSH channel
                             up, 0 to turn it off, default is the same as `timeout_ops`

        Returns:
            (FileTransferResult): Result of transfer. `verified` is always False since the device
                                  does not report the checksum of the stored image.

        Notes:
            Missing or empty image is not uploaded.
            Transfers on the same driver serialize device setup and cleanup.
            Cancellation waits for active file operations and cleanup to finish.
        """
        filename = os.fspath(filename)  # TypeError for streams
        result = await self._put_file(
            filename,
            "fgt-secondary-image" if secondary else "fgt-image",
            reboots=not secondary,
            force_scp_config=force_scp_config,
            cleanup=cleanup,
            progress_handler=progress_handler,
            prevent_timeout=prevent_timeout,
        )
        if result.transferred:
            if secondary:
                logger.info("Firmware image uploaded to the secondary partition")
            else:
                logger.info("Firmware image uploaded, device is upgrading and rebooting")
        return result

    async def _put_file(self,
                        filename: str,
                        remote_name: str,
                        reboots: bool,
                        force_scp_config: Optional[bool],
                        cleanup: bool,
                        progress_handler: Optional[Callable],
                        prevent_timeout: Optional[float],
                        ) -> FileTransferResult:
        """Upload a local file to a FortiOS special remote file.

        `reboots` tells that the device reboots after a successful upload, in which case the SCP
        setting is not restored.
        """
        async with self._transfer_lock:
            result = FileTransferResult(False, False, False)
            try:
                size = os.path.getsize(filename)
            except OSError:
                size = 0
            if not size:
                logger.warning("'%s' does not exist or is empty!", filename)
                return result

            setup = asyncio.create_task(self._ensure_scp_capability(force=force_scp_config))
            uploaded = False
            try:
                scp_capability = await _finish_before_cancelling(setup)
                if scp_capability is False:
                    logger.error("SCP feature is not enabled on device!")
                    return result

                logger.debug("uploading '%s' to '%s'", filename, remote_name)
                transfer = asyncio.create_task(self._async_file_transfer(
                    "put",
                    str(filename),
                    remote_name,
                    progress_handler=progress_handler,
                    prevent_timeout=prevent_timeout,
                    block_size=128000,
                ))
                try:
                    uploaded = await asyncio.shield(transfer)
                except asyncio.CancelledError:
                    transfer.cancel()
                    await _finish_before_cancelling(transfer)
                    raise
                result.transferred = result.exists = uploaded
                return result
            finally:
                if (not (uploaded and reboots) and cleanup and not setup.cancelled()
                        and setup.exception() is None and setup.result()):
                    await _finish_before_cancelling(self._cleanup_after_transfer())
