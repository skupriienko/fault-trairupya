"""BLUE-2: Reproducible-build & AI-patch chain-of-custody attestation cut verifier."""

from __future__ import annotations

import hmac
import os
import subprocess  # nosec B404
import unicodedata
from collections import deque
from collections.abc import Sequence
from hashlib import sha256
from pathlib import Path
from typing import Any

from fault_trairupya.contracts import (
    invariant_contract,
    rule_contract,
    sanitize_payload_fail_closed,
    sanitize_text_fail_closed,
    seal_receipt,
)
from fault_trairupya.rust_bridge import call_rust_worker

DOMAIN_SOURCE_BLOB = 0x10
DOMAIN_PATCH_HUNK = 0x11
DOMAIN_TOOLCHAIN_SPEC = 0x12
DOMAIN_BUILD_ARTIFACT = 0x13
VALID_DOMAIN_PREFIXES = frozenset(
    {DOMAIN_SOURCE_BLOB, DOMAIN_PATCH_HUNK, DOMAIN_TOOLCHAIN_SPEC, DOMAIN_BUILD_ARTIFACT}
)

_KIND_TO_PREFIX: dict[str, int | None] = {
    "source": DOMAIN_SOURCE_BLOB,
    "patch_hunk": DOMAIN_PATCH_HUNK,
    "toolchain": DOMAIN_TOOLCHAIN_SPEC,
    "artifact": DOMAIN_BUILD_ARTIFACT,
    "ambient": None,
}
_INF_CAP = 1_000_000_000


def canonicalize_hunk_text(text: str) -> bytes:
    """Canonicalize text patch hunk or source blob with idempotent NFC and CRLF->LF."""
    sanitize_text_fail_closed(text, label="patch_hunk_text")
    nfc = unicodedata.normalize("NFC", text)
    lf = nfc.replace("\r\n", "\n").replace("\r", "\n")
    return lf.encode("utf-8")


def domain_sha256_hex(domain_prefix: int, payload: bytes) -> str:
    """Hash payload with mandatory 1-byte domain prefix and 8-byte big-endian length frame."""
    if domain_prefix not in VALID_DOMAIN_PREFIXES:
        raise ValueError(f"invalid domain prefix: 0x{domain_prefix:02x}")
    header = bytes([domain_prefix]) + len(payload).to_bytes(8, "big")
    return sha256(header + payload).hexdigest()


def verify_domain_digest_constant_time(
    domain_prefix: int,
    payload: bytes,
    expected_sha256: str,
) -> bool:
    """Verify domain-separated SHA-256 digest in constant time via hmac.compare_digest."""
    computed = domain_sha256_hex(domain_prefix, payload)
    return hmac.compare_digest(
        computed.encode("ascii"), expected_sha256.strip().lower().encode("ascii")
    )


def _normalize_manifest_nfc(manifest: dict[str, Any]) -> dict[str, Any]:
    """Normalize text node contents to NFC so Rust and Python receive identical UTF-8."""
    out = dict(manifest)
    nodes = manifest.get("nodes")
    if isinstance(nodes, list):
        norm_nodes: list[Any] = []
        for item in nodes:
            if (
                isinstance(item, dict)
                and not item.get("is_binary", False)
                and isinstance(item.get("content"), str)
            ):
                copied = dict(item)
                copied["content"] = unicodedata.normalize("NFC", copied["content"])
                norm_nodes.append(copied)
            else:
                norm_nodes.append(item)
        out["nodes"] = norm_nodes
    return out


def _extract_node_payload(node: dict[str, Any]) -> bytes:
    if isinstance(node.get("content_hex"), str):
        return bytes.fromhex(node["content_hex"].strip())
    content = str(node.get("content", ""))
    if bool(node.get("is_binary", False)):
        return content.encode("utf-8")
    return canonicalize_hunk_text(content)


def _eval_single_node(
    node_id: str,
    node: dict[str, Any],
    attested_map: dict[str, bool],
    node_digests: dict[str, str],
    mismatches: list[dict[str, Any]],
) -> None:
    kind = str(node.get("kind", ""))
    if kind not in _KIND_TO_PREFIX:
        raise ValueError(f"unknown provenance node kind: {kind}")
    req_prefix = _KIND_TO_PREFIX[kind]
    if req_prefix is None:
        attested_map[node_id] = False
        return
    if (
        "domain_prefix" in node
        and node["domain_prefix"] is not None
        and int(node["domain_prefix"]) != req_prefix
    ):
        mismatches.append(
            {
                "computed_sha256": None,
                "expected_sha256": node.get("expected_sha256"),
                "node_id": node_id,
                "reason": "DOMAIN_PREFIX_MISMATCH",
            }
        )
        attested_map[node_id] = False
        return
    if not isinstance(node.get("content"), str) and not isinstance(node.get("content_hex"), str):
        attested_map[node_id] = bool(node.get("attested", False))
        return
    _verify_node_content(node_id, node, req_prefix, attested_map, node_digests, mismatches)


def _verify_node_content(
    node_id: str,
    node: dict[str, Any],
    req_prefix: int,
    attested_map: dict[str, bool],
    node_digests: dict[str, str],
    mismatches: list[dict[str, Any]],
) -> None:
    payload = _extract_node_payload(node)
    computed = domain_sha256_hex(req_prefix, payload)
    node_digests[node_id] = computed
    expected = node.get("expected_sha256")
    if isinstance(expected, str) and not hmac.compare_digest(
        computed.encode("ascii"), expected.lower().encode("ascii")
    ):
        mismatches.append(
            {
                "computed_sha256": computed,
                "expected_sha256": expected,
                "node_id": node_id,
                "reason": "SHA256_DIGEST_MISMATCH",
            }
        )
        attested_map[node_id] = False
        return
    attested_map[node_id] = bool(node.get("attested", True))


class _Dinic:
    def __init__(self, n: int) -> None:
        self.adj: list[list[list[int]]] = [[] for _ in range(n)]
        self.level = [-1] * n
        self.ptr = [0] * n

    def add_edge(self, u: int, v: int, cap: int) -> None:
        self.adj[u].append([v, len(self.adj[v]), cap])
        self.adj[v].append([u, len(self.adj[u]) - 1, 0])

    def _bfs(self, s: int, t: int) -> bool:
        self.level = [-1] * len(self.adj)
        self.level[s] = 0
        q: deque[int] = deque([s])
        while q:
            u = q.popleft()
            for to, _rev, cap in self.adj[u]:
                if cap > 0 and self.level[to] < 0:
                    self.level[to] = self.level[u] + 1
                    q.append(to)
        return self.level[t] >= 0

    def _dfs(self, u: int, t: int, pushed: int) -> int:
        if pushed == 0 or u == t:
            return pushed
        while self.ptr[u] < len(self.adj[u]):
            edge = self.adj[u][self.ptr[u]]
            to, rev, cap = edge[0], edge[1], edge[2]
            if self.level[u] + 1 == self.level[to] and cap > 0:
                tr = self._dfs(to, t, min(pushed, cap))
                if tr > 0:
                    edge[2] -= tr
                    self.adj[to][rev][2] += tr
                    return tr
            self.ptr[u] += 1
        return 0

    def max_flow(self, s: int, t: int) -> int:
        flow = 0
        while self._bfs(s, t):
            self.ptr = [0] * len(self.adj)
            while True:
                pushed = self._dfs(s, t, _INF_CAP)
                if pushed == 0:
                    break
                flow += pushed
        return flow


def _flow_with_removed(
    node_ids: list[str],
    unattested: set[str],
    targets: set[str],
    edges: list[tuple[str, str, int]],
    removed: list[bool],
) -> int:
    idx_map = {nid: i for i, nid in enumerate(node_ids)}
    s_idx = len(node_ids)
    t_idx = s_idx + 1
    dinic = _Dinic(len(node_ids) + 2)
    for u in sorted(unattested - targets):
        dinic.add_edge(s_idx, idx_map[u], _INF_CAP)
    for tgt in sorted(targets - unattested):
        dinic.add_edge(idx_map[tgt], t_idx, _INF_CAP)
    for i, (u, v, cap) in enumerate(edges):
        if not removed[i]:
            dinic.add_edge(idx_map[u], idx_map[v], cap)
    return dinic.max_flow(s_idx, t_idx)


def _lexicographic_mincut(
    node_ids: list[str],
    unattested: set[str],
    targets: set[str],
    edges: list[tuple[str, str, int]],
) -> tuple[int, list[dict[str, Any]]]:
    removed = [False] * len(edges)
    initial_flow = _flow_with_removed(node_ids, unattested, targets, edges, removed)
    cur_flow = initial_flow
    cut_edges: list[dict[str, Any]] = []
    for i, (src, dst, cap) in enumerate(edges):
        if cur_flow == 0:
            break
        removed[i] = True
        next_flow = _flow_with_removed(node_ids, unattested, targets, edges, removed)
        if cur_flow - next_flow == cap:
            cur_flow = next_flow
            cut_edges.append({"capacity": cap, "dst": dst, "src": src})
        else:
            removed[i] = False
    return initial_flow, cut_edges


def _resolve_double_run_slot(dr: dict[str, Any], slot: str) -> str:
    hex_val = dr.get(f"{slot}_hex")
    if isinstance(hex_val, str):
        return domain_sha256_hex(DOMAIN_BUILD_ARTIFACT, bytes.fromhex(hex_val.strip()))
    content_val = dr.get(f"{slot}_content")
    if isinstance(content_val, str):
        return domain_sha256_hex(DOMAIN_BUILD_ARTIFACT, content_val.encode("utf-8"))
    sha_val = dr.get(f"{slot}_sha256")
    if isinstance(sha_val, str):
        return sha_val.lower()
    return ""


def _parse_edges(
    manifest: dict[str, Any],
    all_nodes: set[str],
) -> list[tuple[str, str, int]]:
    edges_raw = manifest.get("edges", [])
    if not isinstance(edges_raw, list):
        raise ValueError("edges must be list")
    merged: dict[tuple[str, str], int] = {}
    for item in edges_raw:
        if not isinstance(item, dict):
            raise ValueError("edge entry must be object")
        src = str(item.get("src", ""))
        dst = str(item.get("dst", ""))
        cap = int(item.get("capacity", 1))
        if not src or not dst or cap <= 0:
            raise ValueError("edge requires non-empty src/dst and positive capacity")
        all_nodes.update((src, dst))
        merged[(src, dst)] = merged.get((src, dst), 0) + cap
    return [(u, v, merged[(u, v)]) for u, v in sorted(merged)]


def _index_nodes_by_id(nodes_raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(nodes_raw, list):
        raise ValueError("missing nodes array")
    by_id: dict[str, dict[str, Any]] = {}
    for item in nodes_raw:
        if not isinstance(item, dict):
            raise ValueError("node entry must be object")
        nid = item.get("id")
        if not isinstance(nid, str) or not nid:
            raise ValueError("node id must be non-empty")
        by_id[nid] = item
    return by_id


def _verify_python(manifest: dict[str, Any]) -> dict[str, Any]:
    by_id = _index_nodes_by_id(manifest.get("nodes"))
    attested_map: dict[str, bool] = {}
    node_digests: dict[str, str] = {}
    mismatches: list[dict[str, Any]] = []
    artifact_ids = {nid for nid, n in by_id.items() if n.get("kind") == "artifact"}
    for nid in sorted(by_id):
        _eval_single_node(nid, by_id[nid], attested_map, node_digests, mismatches)
    raw_targets = manifest.get("target_artifacts")
    targets = set(raw_targets) if isinstance(raw_targets, list) and raw_targets else artifact_ids
    all_nodes = set(attested_map) | set(targets)
    edges = _parse_edges(manifest, all_nodes)
    unattested = {n for n in all_nodes if not attested_map.get(n, False)}
    return _assemble_provenance_result(
        manifest, targets, all_nodes, unattested, edges, node_digests, mismatches
    )


def _eval_double_run_pair(manifest: dict[str, Any]) -> tuple[bool, str, str]:
    dr = manifest.get("double_run")
    if not isinstance(dr, dict):
        return (False, "", "")
    d1 = _resolve_double_run_slot(dr, "run1")
    d2 = _resolve_double_run_slot(dr, "run2")
    if not d1 or not d2:
        return (False, d1, d2)
    eq = hmac.compare_digest(d1.encode("ascii"), d2.encode("ascii"))
    return (eq, d1, d2)


def _is_provenance_white(
    targets: set[str],
    mismatches: list[dict[str, Any]],
    direct_tainted: list[str],
    dr_eq: bool,
    mincut_cap: int,
) -> bool:
    if not targets or mismatches or direct_tainted:
        return False
    return dr_eq and mincut_cap == 0


def _assemble_provenance_result(
    manifest: dict[str, Any],
    targets: set[str],
    all_nodes: set[str],
    unattested: set[str],
    edges: list[tuple[str, str, int]],
    node_digests: dict[str, str],
    mismatches: list[dict[str, Any]],
) -> dict[str, Any]:
    direct_tainted = sorted(targets & unattested)
    mincut_cap, cut_edges = _lexicographic_mincut(sorted(all_nodes), unattested, targets, edges)
    dr_eq, d1, d2 = _eval_double_run_pair(manifest)
    is_white = _is_provenance_white(targets, mismatches, direct_tainted, dr_eq, mincut_cap)
    return seal_receipt(
        {
            "digest_mismatches": mismatches,
            "direct_tainted_targets": direct_tainted,
            "divergent_digest_pair": None if dr_eq else [d1, d2],
            "double_run_equal": dr_eq,
            "double_run_sha256": [d1, d2],
            "min_unattested_cut_edges": cut_edges,
            "node_digests": node_digests,
            "ok": True,
            "target_artifacts": sorted(targets),
            "unattested_mincut_capacity": mincut_cap,
            "unattested_nodes": sorted(unattested),
            "verdict": "WHITE" if is_white else "BLACK",
        }
    )


@invariant_contract("manifest_bytes <= 4194304 and domain_prefixes <= {0x10, 0x11, 0x12, 0x13}")
@rule_contract("WHITE iff double_run_equal and unattested_mincut_capacity == 0 and no mismatches")
def verify_patch_provenance_cut(
    manifest: dict[str, Any],
    *,
    use_rust: bool = True,
) -> dict[str, Any]:
    """Verify 0x10..0x13 patch hunk provenance, double-run equality, and zero unattested min-cut."""
    sanitize_payload_fail_closed(manifest, label="provenance_manifest")
    norm_manifest = _normalize_manifest_nfc(manifest)
    if use_rust:
        rpc = dict(norm_manifest)
        rpc["cmd"] = "verify_patch_cut"
        rust_res = call_rust_worker(rpc)
        if rust_res is not None:
            return rust_res
    return _verify_python(norm_manifest)


def _scrubbed_envelope(slot: str, tz: str, locale: str) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "SOURCE_DATE_EPOCH": "1700000000",
        "PYTHONHASHSEED": "0",
        "TZ": tz,
        "LC_ALL": locale,
        "BUILD_PERTURBATION_SLOT": slot,
    }


def _execute_single_build(
    cmd: list[str],
    env: dict[str, str],
    cwd: Path | None,
    output_file: Path | None,
    timeout: float,
) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        shell=False,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        timeout=timeout,
        check=False,
    )  # nosec B603
    artifact_bytes = (
        output_file.read_bytes() if output_file and output_file.is_file() else proc.stdout
    )
    return proc.returncode, domain_sha256_hex(DOMAIN_BUILD_ARTIFACT, artifact_bytes)


def run_perturbed_double_build(
    argv: Sequence[str],
    *,
    cwd: Path | None = None,
    output_file: Path | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Execute an argv list twice across perturbed environments with shell=False and DEVNULL."""
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("argv must be a non-empty sequence of argument strings (shell=False)")
    if timeout <= 0 or timeout > 60.0:
        raise ValueError("timeout must be in (0, 60.0] seconds")
    cmd = [sanitize_text_fail_closed(str(arg), label="argv_token") for arg in argv]
    rc1, d1 = _execute_single_build(
        cmd, _scrubbed_envelope("alpha", "UTC", "C"), cwd, output_file, timeout
    )
    rc2, d2 = _execute_single_build(
        cmd, _scrubbed_envelope("omega", "Pacific/Kiritimati", "C.UTF-8"), cwd, output_file, timeout
    )
    eq = rc1 == 0 and rc2 == 0 and hmac.compare_digest(d1.encode("ascii"), d2.encode("ascii"))
    return seal_receipt(
        {
            "divergent_digest_pair": None if eq else [d1, d2],
            "double_run_equal": eq,
            "double_run_sha256": [d1, d2],
            "exit_codes": [rc1, rc2],
            "ok": True,
            "verdict": "WHITE" if eq else "BLACK",
        }
    )
