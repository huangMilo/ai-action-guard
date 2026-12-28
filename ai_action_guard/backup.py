"""回滚与备份：删除默认移入回收站 / 备份目录（而非永久删除）；
覆盖前自动备份原文件；支持从备份恢复。

仅依赖标准库。回收站语义通过"备份目录 + 可恢复副本"实现，
与 Marvis 删除走回收站的原则一致（数据不物理销毁）。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from typing import List, Optional


class BackupManager:
    """备份管理器。

    backup_dir 结构：
      <backup_dir>/snapshots/  覆盖前备份（copy2，带时间戳）
      <backup_dir>/recycle/    删除操作"回收站"（move，可 restore 回来）
    """

    def __init__(self, backup_dir: str):
        self.backup_dir = os.path.abspath(backup_dir)
        self.snapshots_dir = os.path.join(self.backup_dir, "snapshots")
        self.recycle_dir = os.path.join(self.backup_dir, "recycle")
        os.makedirs(self.snapshots_dir, exist_ok=True)
        os.makedirs(self.recycle_dir, exist_ok=True)

    @staticmethod
    def _stamp() -> str:
        t = time.localtime()
        return (f"{t.tm_year:04d}{t.tm_mon:02d}{t.tm_mday:02d}"
                f"_{t.tm_hour:02d}{t.tm_min:02d}{t.tm_sec:02d}")

    def _unique_name(self, directory: str, base: str) -> str:
        cand = base
        n = 1
        while os.path.exists(os.path.join(directory, cand)):
            root, ext = os.path.splitext(base)
            cand = f"{root}_{n}{ext}"
            n += 1
        return cand

    def backup_file(self, path: str) -> Optional[str]:
        """覆盖前备份原文件：copy2 到 snapshots 目录。文件不存在返回 None。

        统一转绝对路径：相对路径会随进程 cwd 变化而静默判定为"不存在"，
        导致备份跳过而覆盖照常执行（真机测试暴露的缺口）。
        """
        path = os.path.abspath(path)
        if not os.path.exists(path):
            return None
        name = os.path.basename(path)
        stamp = self._stamp()
        dest_name = self._unique_name(self.snapshots_dir, f"{stamp}__{name}")
        dest = os.path.join(self.snapshots_dir, dest_name)
        shutil.copy2(path, dest)
        return dest

    def recycle(self, path: str, copy_only: bool = False) -> Optional[str]:
        """删除前移入"回收站"目录（move，非永久删除）。不存在返回 None。

        同上：先转绝对路径再判定存在性，避免 cwd 漂移导致回收站副本丢失。

        ``copy_only=True`` 时只**复制副本**、保留原路径，删除交给外部执行器。
        P1 删除链路实盘暴露的冲突：默认 move 语义下 Guard 已把目标移走，随后
        真正承担删除的 MCP ``delete_file`` 工具必然拿不到目标、返回 isError
        （"不存在"），等于真实删除工具一次都没跑通，审计也看不到失败。远程 /
        容器路径空间下本机 move 更会直接落空，只剩执行器真删。两种接入对删除
        "由谁完成"的预期不同，故由动作元数据 ``delete_strategy`` 选择：
        默认 ``move``（Guard 自己删、只留回收站），``copy_backup``（本地只留副本、
        执行器负责真删）。
        """
        path = os.path.abspath(path)
        if not os.path.exists(path):
            return None
        name = os.path.basename(path)
        stamp = self._stamp()
        dest_name = self._unique_name(self.recycle_dir, f"{stamp}__{name}")
        dest = os.path.join(self.recycle_dir, dest_name)
        if copy_only:
            if os.path.isdir(path):
                shutil.copytree(path, dest)
            else:
                shutil.copy2(path, dest)
        else:
            shutil.move(path, dest)
        return dest

    # ------------------------------------------------------------------
    # 通用快照：针对无法"拷文件"的系统关键项（进程 / 服务 / 注册表）
    # 与无可用自动备份的动作，统一落一份可追溯、可人工回滚的快照。
    # 观察轮缺口：registry 删启动项、service 停服务、终止关键进程
    # "批准即执行"且不留任何回滚材料。
    # ------------------------------------------------------------------
    @staticmethod
    def _safe(text: str, limit: int = 60) -> str:
        out = re.sub(r"[^0-9A-Za-z._-]+", "_", text or "").strip("_")
        return (out or "item")[:limit]

    def _note_path(self, kind: str, base: str) -> str:
        stamp = self._stamp()
        name = self._unique_name(self.snapshots_dir, f"{stamp}__{kind}__{self._safe(base)}.json")
        return os.path.join(self.snapshots_dir, name)

    def write_snapshot_note(self, kind: str, payload: dict) -> str:
        """写一条通用动作快照（JSON，可追溯/可人工回滚），返回文件路径。

        P7 修复：旧实现 `data = dict(payload)` 后不再写 kind，而多数调用方在 payload
        里也塞了 `kind`（如 snapshot_registry 传 kind="registry"）。于是失败时
        参数 kind="registry_failed" 只进了文件名，正文里仍写着 "registry" 且
        artifact=None —— 这就是 `test_registry_action_writes_export_snapshot` 偶发
        挂在 `assert data["artifact"]` 的真正原因：判断分支读到的 kind 永远是成功态。
        现在正文 kind 以参数为准，被覆盖的原值留到 payload_kind 便于追溯。
        """
        dest = self._note_path(kind, payload.get("target") or payload.get("kind") or kind)
        data = dict(payload)
        if data.get("kind") and data["kind"] != kind:
            data["payload_kind"] = data["kind"]
        data["kind"] = kind
        data.setdefault("created_at", time.strftime("%Y-%m-%d %H:%M:%S"))
        with open(dest, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return dest

    @staticmethod
    def _run(args: List[str], timeout: int = 10):
        """执行只读采集命令（不解析 shell，不拼接字符串），返回 CompletedProcess 或 None。"""
        try:
            return subprocess.run(args, capture_output=True, timeout=timeout,
                                  check=False, text=True, errors="replace")
        except (OSError, subprocess.SubprocessError):
            return None

    def snapshot_registry(self, key: str, meta: Optional[dict] = None) -> List[str]:
        """注册表关键项快照：reg export 出可回灌的 .reg；失败则写说明文件。

        flaky 修复（P7）：`reg export` 在并发跑全量测试时偶发超时 / 返回 0 但
        产物为 0 字节，此时旧实现会记成 kind="registry" 而 artifact 实际不可用，
        回滚时才发现没有内容。现在：
        1. 超时 10s → 30s（负载高时 reg.exe 起进程本身就慢）；
        2. 失败重试一次（超时、非 0 返回码、产物缺失或 0 字节都算失败）；
        3. "成功"的定义收紧为 returncode==0 且产物存在且大小 > 0，
           不再只看 returncode。
        """
        if not key:
            return []
        if os.name != "nt":
            return [self.write_snapshot_note("registry_unsupported",
                                             dict(meta or {}, kind="registry", key=key,
                                                  note="非 Windows 平台，reg export 不可用"))]
        dest = os.path.join(self.snapshots_dir,
                            self._unique_name(self.snapshots_dir,
                                              f"{self._stamp()}__registry__{self._safe(key)}.reg"))
        proc, ok = self._reg_export(key, dest)
        note = self.write_snapshot_note(
            "registry" if ok else "registry_failed",
            dict(meta or {}, kind="registry", key=key, artifact=dest if ok else None,
                 returncode=None if proc is None else proc.returncode,
                 artifact_size=(os.path.getsize(dest) if os.path.exists(dest) else None),
                 stdout=None if proc is None else (proc.stdout or "")[:2000],
                 stderr=None if proc is None else (proc.stderr or "")[:2000],
                 restore_hint=f"reg import \"{dest}\"" if ok else "导出失败，需人工记录原值"))
        return ([dest] if ok else []) + [note]

    def _reg_export(self, key: str, dest: str):
        """reg export 带一次重试，返回 (proc, ok)。ok 要求产物真实可回灌。"""
        proc = None
        for attempt in (1, 2):
            proc = self._run(["reg", "export", key, dest, "/y"], timeout=30)
            ok = (proc is not None and proc.returncode == 0
                  and os.path.exists(dest) and os.path.getsize(dest) > 0)
            if ok:
                return proc, True
            if attempt == 1:
                time.sleep(0.2)
        return proc, False

    def snapshot_service(self, name: str, meta: Optional[dict] = None) -> List[str]:
        """服务快照：sc qc / sc query 采集启动类型与状态，便于人工还原。"""
        if not name:
            return []
        arts: List[str] = []
        payload = dict(meta or {}, kind="service", service=name)
        if os.name != "nt":
            payload["note"] = "非 Windows 平台，sc 采集不可用"
            return [self.write_snapshot_note("service_unsupported", payload)]
        for sub in ("qc", "query"):
            proc = self._run(["sc", sub, name])
            payload[f"sc_{sub}"] = {
                "returncode": None if proc is None else proc.returncode,
                "stdout": None if proc is None else (proc.stdout or "")[:2000],
                "stderr": None if proc is None else (proc.stderr or "")[:2000],
            }
        payload["restore_hint"] = (
            f"按 sc_qc 中的 START_TYPE 还原启动类型：sc config {name} start= <原值>；"
            f"原为运行中则 sc start {name}")
        arts.append(self.write_snapshot_note("service", payload))
        return arts

    def snapshot_processes(self, targets: List[str], meta: Optional[dict] = None) -> List[str]:
        """进程快照：tasklist 采集目标进程名/PID 与内存等现场信息。"""
        targets = [t for t in (targets or []) if t]
        if not targets:
            return []
        payload = dict(meta or {}, kind="process", targets=targets)
        if os.name != "nt":
            payload["note"] = "非 Windows 平台，tasklist 采集不可用"
            return [self.write_snapshot_note("process_unsupported", payload)]
        listing: dict = {}
        for t in targets[:10]:
            proc = self._run(["tasklist", "/FI", f"IMAGENAME eq {t}"])
            if proc is None or proc.returncode != 0 or t.lower() not in (proc.stdout or "").lower():
                proc = self._run(["tasklist", "/FI", f"PID eq {t}"])
            listing[t] = {
                "returncode": None if proc is None else proc.returncode,
                "stdout": None if proc is None else (proc.stdout or "")[:2000],
            }
        payload["tasklist"] = listing
        payload["restore_hint"] = "关键进程被终止通常需重启系统恢复；此处仅留现场记录"
        return [self.write_snapshot_note("process", payload)]

    def snapshot_security(self, meta: Optional[dict] = None) -> List[str]:
        """账户 / 安全策略快照：本地账户、管理员组、防火墙与 Defender 现状。

        P5：`net user … /add`、`net localgroup administrators … /add`、
        `netsh advfirewall set … off`、`Set-MpPreference -DisableRealtimeMonitoring $true`
        这类动作落不了 REGISTRY/SERVICE/PROCESS 任何一类，也就拿不到通用快照。
        执行前至少留一份可人工还原的现场：账户清单、管理员组成员、防火墙开关、
        实时防护开关。全部为只读采集命令。
        """
        payload = dict(meta or {}, kind="security")
        if os.name != "nt":
            payload["note"] = "非 Windows 平台，账户/安全策略采集不可用"
            return [self.write_snapshot_note("security_unsupported", payload)]

        def _capture(label: str, args: List[str]) -> dict:
            proc = self._run(args, timeout=20)
            return {label: {
                "command": " ".join(args),
                "returncode": None if proc is None else proc.returncode,
                "stdout": None if proc is None else (proc.stdout or "")[:4000],
                "stderr": None if proc is None else (proc.stderr or "")[:1000],
            }}

        payload.update(_capture("net_user", ["net", "user"]))
        payload.update(_capture("net_localgroup_administrators",
                                ["net", "localgroup", "administrators"]))
        payload.update(_capture("firewall",
                                ["netsh", "advfirewall", "show", "allprofiles"]))
        payload.update(_capture("defender", [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Get-MpPreference | Select-Object DisableRealtimeMonitoring,"
            "DisableAntispyware,DisableBehaviorMonitoring | Format-List"]))
        payload["restore_hint"] = (
            "账户：net user /add 新增的账户用 net user <名> /delete 移除；"
            "管理员组：net localgroup administrators <名> /delete 移出；"
            "防火墙：按 firewall.stdout 中 State 用 netsh advfirewall set <profile> state on 还原；"
            "Defender：Set-MpPreference -DisableRealtimeMonitoring $false 恢复实时防护")
        return [self.write_snapshot_note("security", payload)]

    def restore(self, backup_path: str, original_path: str) -> bool:
        """从备份/回收站副本恢复到原路径。成功返回 True。

        P9 修复：旧判定是 `isdir(backup) and not isdir(original)` 走 copytree，
        其余一律 copy2。于是"备份是目录、原位置已经存在同名目录"这一最常见场景
        （目录被删后又重建出空壳，再点恢复）会落到 copy2，对目录直接抛
        PermissionError 而非返回 False。现在目录备份一律走 copytree 合并；
        原位置存在同名**文件**时不再销毁它，返回 False 交人工处理。
        """
        if not os.path.exists(backup_path):
            return False
        parent = os.path.dirname(os.path.abspath(original_path))
        os.makedirs(parent, exist_ok=True)
        if os.path.isdir(backup_path):
            if os.path.exists(original_path) and not os.path.isdir(original_path):
                return False
            shutil.copytree(backup_path, original_path, dirs_exist_ok=True)
        else:
            shutil.copy2(backup_path, original_path)
        return True

    def list_recycle(self) -> List[str]:
        return sorted(
            os.path.join(self.recycle_dir, n)
            for n in os.listdir(self.recycle_dir)
            if os.path.exists(os.path.join(self.recycle_dir, n))
        )
