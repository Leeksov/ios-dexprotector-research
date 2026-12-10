"""
Hex-Rays microcode optimizer for DexProtector-style CFF on ARM64.

The optimizer runs at MMAT_LOCOPT, after local simplification but before
global optimization and structuring. It performs bounded constant propagation
only around writes to the recovered CFF state slot, then rewrites edges away
from the dispatcher.

Important safety properties:

* the Mach-O and IDB bytes are never patched;
* low-confidence functions are left untouched;
* path exploration has hard depth/node/time limits;
* common join-block side effects are cloned onto specialized predecessor
  edges instead of being skipped;
* ambiguous edges remain routed through the original dispatcher.
"""

from __future__ import annotations

import json
import os
import sys
import time
import traceback
from dataclasses import asdict, dataclass, field
from pathlib import Path

import ida_bytes
import ida_funcs
import ida_gdl
import ida_hexrays
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_nalt
import ida_segment


PLUGIN_DIR = Path(__file__).resolve().parent
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

import dp_cff_core


# Validated full-mode defaults. Aggressive rewrites are still gated by the
# persistent per-function preflight allowlist (FULL_READY_ONLY).
ENABLED = True
AUDIT_ONLY = False
VERBOSE = True
VERIFY_AFTER_REWRITE = True
AUTO_ANALYZE_IN_HOOK = False
DEBUG_MATURITY = False
DEBUG_VERIFY_STAGES = False
REWRITE_LOOP_TRAPS = True
REWRITE_SHARED_SELECTORS = True
LOCALIZE_RESIDUAL_DISPATCHER = True
FULL_READY_ONLY = True

# Additive residual-finite-selector pass. It edge-exactly deflattens joins the
# excl-scoped passes leave behind, but the resulting microcode -- while it
# passes mba.verify() -- can occasionally defeat Hex-Rays' downstream cfunc
# structuring (observed: 0x3CF24 -> no cfunc). So it is gated to an allowlist of
# EAs whose *real* F5 output was confirmed clean. None = apply to all functions
# (aggressive; only for measurement, not the shipped default).
RESIDUAL_FINSEL_ALLOW = frozenset({0xCDCC, 0x10A208})

MIN_MCODE_BLOCKS = 8
MIN_MCODE_DISPATCH_PREDS = 4
MAX_RESOLVE_DEPTH = 256
MAX_RESOLVE_NODES = 16384
MAX_FUNCTION_SECONDS = 10.0
MAX_JOIN_INSNS = 16
MAX_JOIN_PREDS = 12
MAX_EDGE_EXPANSIONS = 2048
MAX_SHARED_SELECTOR_PREDS = 64
MAX_SELECTOR_CLONES = 64
MAX_LOCALIZED_DISPATCH_BLOCKS = 1024
MAX_RECURSIVE_FANIN_DEPTH = 16
MAX_RECURSIVE_FANIN_INSNS = 96
MAX_VALUE_SET_SIZE = 64
LOOP_TRAP_TARGET = -1


def _log(message):
    print("[DP-CFF] %s" % message)


def _mask_for_size(size):
    bits = max(1, int(size)) * 8
    if bits >= 64:
        return 0xFFFFFFFFFFFFFFFF
    return (1 << bits) - 1


def _u(value, size):
    return int(value) & _mask_for_size(size)


def _read_readonly_scalar(address, size):
    """Read an exact little-endian scalar from a loaded non-writable segment."""
    address = int(address)
    size = int(size)
    segment = ida_segment.getseg(address)
    if (
        segment is None
        or size not in (1, 2, 4, 8)
        or address + size > int(segment.end_ea)
        or segment.perm & ida_segment.SEGPERM_WRITE
        or not all(
            ida_bytes.is_loaded(address + offset)
            for offset in range(size)
        )
    ):
        return None
    data = ida_bytes.get_bytes(address, size)
    if data is None or len(data) != size:
        return None
    return int.from_bytes(data, "little")


def _iter_insns(block):
    insn = block.head
    while insn:
        yield insn
        insn = insn.next


def _is_conditional_jump(insn):
    return (
        insn is not None
        and ida_hexrays.m_jcnd
        <= insn.opcode
        <= ida_hexrays.m_jle
    )


def _same_insn(left, right):
    return (
        left is not None
        and right is not None
        and int(left.obj_id) == int(right.obj_id)
    )


def _insns_before(block, stop):
    result = []
    insn = block.head
    while insn and not _same_insn(insn, stop):
        result.append(insn)
        insn = insn.next
    return result


def _mop_number(mop):
    if mop is None or mop.t != ida_hexrays.mop_n:
        return None
    return int(mop.nnn.value)


def _same_reg(a, b):
    return (
        a is not None
        and b is not None
        and a.t == ida_hexrays.mop_r
        and b.t == ida_hexrays.mop_r
        and int(a.r) == int(b.r)
    )


def _address_key(mop):
    """Normalize xN, xN+#imm, and xN-#imm into (mreg, signed offset)."""
    if mop is None:
        return None
    if mop.t == ida_hexrays.mop_S:
        return (
            dp_cff_core.STACK_MCODE_BASE,
            int(mop.s.off),
        )
    if mop.t == ida_hexrays.mop_r:
        return int(mop.r), 0
    if mop.t != ida_hexrays.mop_d:
        return None
    expression = mop.d
    if expression.opcode not in (ida_hexrays.m_add, ida_hexrays.m_sub):
        return None

    left_number = _mop_number(expression.l)
    right_number = _mop_number(expression.r)
    if expression.l.t == ida_hexrays.mop_r and right_number is not None:
        offset = right_number
        if expression.opcode == ida_hexrays.m_sub:
            offset = -offset
        return int(expression.l.r), int(offset)
    if (
        expression.opcode == ida_hexrays.m_add
        and expression.r.t == ida_hexrays.mop_r
        and left_number is not None
    ):
        return int(expression.r.r), int(left_number)
    return None


def _is_state_store(insn, state_key):
    return bool(
        insn is not None
        and (
            (
                insn.opcode == ida_hexrays.m_stx
                and _address_key(insn.d) == state_key
            )
            or (
                insn.opcode == ida_hexrays.m_mov
                and insn.d.t == ida_hexrays.mop_S
                and _address_key(insn.d) == state_key
            )
        )
    )


def _mop_stack_keys(mop):
    """Yield promoted stack-variable keys contained in a micro-operand."""
    if mop is None:
        return
    key = _address_key(mop)
    if key is not None and key[0] == dp_cff_core.STACK_MCODE_BASE:
        yield key
    if mop.t != ida_hexrays.mop_d:
        return
    expression = mop.d
    yield from _mop_stack_keys(expression.l)
    yield from _mop_stack_keys(expression.r)
    yield from _mop_stack_keys(expression.d)


def _calibrate_state_mcode_key(mba, analysis, dispatcher):
    """
    Match assembly state accesses to promoted mop_S operands by instruction EA.

    X29-relative locals and computed frame aliases cannot be converted to a
    Hex-Rays stack offset arithmetically in every function. Instruction
    provenance provides an exact, function-local mapping.
    """
    func = ida_funcs.get_func(analysis.function_ea)
    if not func:
        return analysis.state_mcode_key
    blocks, by_start = dp_cff_core.collect_blocks(func)
    writes = dp_cff_core.collect_constant_writes(blocks)
    store_eas = {
        int(ea)
        for ea, _value, _block_ea in writes.get(
            analysis.state_key, ()
        )
    }
    load_eas = set()
    asm_dispatcher = by_start.get(analysis.dispatcher_ea)
    if asm_dispatcher is not None:
        aliases = {}
        for ea in dp_cff_core.iter_block_heads(asm_dispatcher):
            mnem = dp_cff_core.mnemonic(ea)
            ops = dp_cff_core.operands(ea)
            dp_cff_core.update_address_aliases(
                ea, mnem, ops, aliases
            )
            if (
                dp_cff_core.is_load_mnemonic(mnem)
                and len(ops) >= 2
                and dp_cff_core.memory_key(
                    ops[1], ea, 1, aliases
                )
                == analysis.state_key
            ):
                load_eas.add(int(ea))

    counts = {}
    for serial in range(mba.qty):
        block = mba.get_mblock(serial)
        for insn in _iter_insns(block):
            if int(insn.ea) in store_eas:
                key = _address_key(insn.d)
                if (
                    key is not None
                    and key[0]
                    == dp_cff_core.STACK_MCODE_BASE
                ):
                    counts[key] = counts.get(key, 0) + 4
            if int(insn.ea) in load_eas:
                for mop in (insn.l, insn.r, insn.d):
                    for key in _mop_stack_keys(mop):
                        counts[key] = counts.get(key, 0) + 2
    if counts:
        analysis.state_mcode_key = max(
            counts, key=lambda key: counts[key]
        )
    return analysis.state_mcode_key


def _find_dispatcher_block(mba, dispatcher_ea):
    exact = []
    containing = []
    for serial in range(mba.qty):
        block = mba.get_mblock(serial)
        if block.start == dispatcher_ea:
            exact.append(block)
        elif block.start <= dispatcher_ea < block.end:
            containing.append(block)
    candidates = exact or containing
    if not candidates:
        return None
    return max(candidates, key=lambda block: block.npred())


def _find_case_block(mba, target_ea, dispatcher_serial):
    exact = []
    containing = []
    for serial in range(mba.qty):
        block = mba.get_mblock(serial)
        if block.serial == dispatcher_serial:
            continue
        if block.start == target_ea:
            exact.append(block)
        elif block.start <= target_ea < block.end:
            containing.append(block)
    candidates = exact or containing
    if not candidates:
        return None
    # Prefer a real entry over a duplicate empty/fallthrough microblock.
    return max(
        candidates,
        key=lambda block: (
            block.get_reginsn_qty(),
            block.npred(),
            -block.serial,
        ),
    )


class MicroBlockIndex:
    """One-pass address index for repeated state-to-microblock lookups."""

    def __init__(self, mba, dispatcher_serial):
        self.exact = {}
        self.ranges = []
        for serial in range(mba.qty):
            block = mba.get_mblock(serial)
            if block.serial == dispatcher_serial:
                continue
            self.exact.setdefault(int(block.start), []).append(block)
            self.ranges.append(block)

    @staticmethod
    def _best(candidates):
        if not candidates:
            return None
        return max(
            candidates,
            key=lambda block: (
                block.get_reginsn_qty(),
                block.npred(),
                -block.serial,
            ),
        )

    def find(self, target_ea):
        target_ea = int(target_ea)
        exact = self.exact.get(target_ea)
        if exact:
            return self._best(exact)
        # Case entries normally match a microblock start. The containing
        # fallback is retained for rare split instructions/function chunks.
        return self._best(
            [
                block
                for block in self.ranges
                if block.start <= target_ea < block.end
            ]
        )


class ResolveBudget:
    def __init__(self, deadline):
        self.deadline = deadline
        self.nodes = 0

    def consume(self):
        self.nodes += 1
        return (
            self.nodes <= MAX_RESOLVE_NODES
            and time.monotonic() <= self.deadline
        )


class ConstantResolver:
    """Small, bounded backward evaluator for microcode register expressions."""

    _BINARY = {
        ida_hexrays.m_add: lambda a, b: a + b,
        ida_hexrays.m_sub: lambda a, b: a - b,
        ida_hexrays.m_mul: lambda a, b: a * b,
        ida_hexrays.m_udiv: lambda a, b: None if b == 0 else a // b,
        ida_hexrays.m_umod: lambda a, b: None if b == 0 else a % b,
        ida_hexrays.m_or: lambda a, b: a | b,
        ida_hexrays.m_and: lambda a, b: a & b,
        ida_hexrays.m_xor: lambda a, b: a ^ b,
        ida_hexrays.m_shl: lambda a, b: a << b if b < 64 else 0,
        ida_hexrays.m_shr: lambda a, b: a >> b if b < 64 else 0,
    }

    def __init__(
        self,
        mba,
        deadline,
        allowed_serials=None,
        forced_predecessors=None,
    ):
        self.mba = mba
        self.budget = ResolveBudget(deadline)
        self.memo = {}
        self.allowed_serials = allowed_serials
        self.forced_predecessors = forced_predecessors or {}
        self.invariant_memo = {}
        self.forward_in = None
        self.forward_out = None

    @staticmethod
    def _call_preserves_reg(reg, size):
        """AAPCS64: X19-X29 survive ordinary calls."""
        try:
            processor_reg = ida_hexrays.mreg2reg(
                int(reg), int(size)
            )
            name = (
                ida_idp.get_reg_name(
                    processor_reg, int(size)
                )
                or ""
            ).upper()
        except Exception:
            return False
        if len(name) < 2 or name[0] not in ("W", "X"):
            return False
        try:
            number = int(name[1:])
        except ValueError:
            return False
        return 19 <= number <= 29

    def resolve_for_edge(self, mop, block, before, incoming_pred):
        return self._resolve_mop(
            mop,
            block,
            before,
            incoming_pred,
            0,
            frozenset(),
        )

    def _invariant_constant(self, reg, size):
        key = (int(reg), int(size))
        if key in self.invariant_memo:
            return self.invariant_memo[key]
        probe = ida_hexrays.mop_t()
        probe.make_reg(int(reg), int(size))
        values = set()
        serials = (
            self.allowed_serials
            if self.allowed_serials is not None
            else range(self.mba.qty)
        )
        for serial in serials:
            block = self.mba.get_mblock(int(serial))
            for insn in _iter_insns(block):
                if (
                    insn.opcode
                    in (ida_hexrays.m_call, ida_hexrays.m_icall)
                    and not self._call_preserves_reg(reg, size)
                ):
                    self.invariant_memo[key] = None
                    return None
                if not _same_reg(insn.d, probe):
                    continue
                if (
                    insn.opcode != ida_hexrays.m_mov
                    or insn.l.t != ida_hexrays.mop_n
                ):
                    self.invariant_memo[key] = None
                    return None
                values.add(_u(insn.l.nnn.value, size))
                if len(values) > 1:
                    self.invariant_memo[key] = None
                    return None
        value = next(iter(values)) if len(values) == 1 else None
        self.invariant_memo[key] = value
        return value

    @staticmethod
    def _forward_operand(mop, env):
        if mop is None:
            return None
        if mop.t == ida_hexrays.mop_n:
            return _u(mop.nnn.value, mop.size)
        if (
            mop.t == ida_hexrays.mop_a
            and mop.a.t == ida_hexrays.mop_v
        ):
            return _u(mop.a.g, mop.size)
        if mop.t == ida_hexrays.mop_r:
            value = env.get(int(mop.r))
            return None if value is None else _u(value, mop.size)
        if mop.t != ida_hexrays.mop_d:
            return None
        insn = mop.d
        if insn.opcode == ida_hexrays.m_ldx:
            address = ConstantResolver._forward_operand(
                insn.r, env
            )
            if address is None:
                return None
            return _read_readonly_scalar(
                address, mop.size
            )
        left = ConstantResolver._forward_operand(insn.l, env)
        if insn.opcode in (
            ida_hexrays.m_mov,
            ida_hexrays.m_xdu,
            ida_hexrays.m_xds,
            ida_hexrays.m_low,
        ):
            return left
        right = ConstantResolver._forward_operand(insn.r, env)
        operation = ConstantResolver._BINARY.get(insn.opcode)
        if left is None or right is None or operation is None:
            return None
        try:
            value = operation(left, right)
        except Exception:
            return None
        return None if value is None else _u(value, mop.size)

    def _forward_transfer(self, block, incoming, stop=None):
        env = dict(incoming)
        for insn in _iter_insns(block):
            if stop is not None and _same_insn(insn, stop):
                break
            if insn.opcode in (ida_hexrays.m_call, ida_hexrays.m_icall):
                for reg in list(env):
                    if not self._call_preserves_reg(reg, 8):
                        env.pop(reg, None)
            if insn.d.t != ida_hexrays.mop_r:
                continue
            reg = int(insn.d.r)
            value = None
            if insn.opcode in (
                ida_hexrays.m_mov,
                ida_hexrays.m_xdu,
                ida_hexrays.m_xds,
                ida_hexrays.m_low,
            ):
                value = self._forward_operand(insn.l, env)
            elif insn.opcode in self._BINARY:
                left = self._forward_operand(insn.l, env)
                right = self._forward_operand(insn.r, env)
                if left is not None and right is not None:
                    try:
                        value = self._BINARY[insn.opcode](
                            left, right
                        )
                    except Exception:
                        value = None
            if value is None:
                env.pop(reg, None)
            else:
                env[reg] = _u(value, insn.d.size)
        return env

    def _build_forward_constants(self):
        if self.forward_in is not None:
            return
        allowed = (
            set(self.allowed_serials)
            if self.allowed_serials is not None
            else set(range(self.mba.qty))
        )
        incoming = {serial: None for serial in allowed}
        outgoing = {serial: None for serial in allowed}
        pending = [0] if 0 in allowed else []
        queued = set(pending)
        steps = 0
        limit = max(64, min(32768, len(allowed) * 32))
        while pending and steps < limit:
            serial = pending.pop(0)
            queued.discard(serial)
            steps += 1
            block = self.mba.get_mblock(serial)
            if serial == 0:
                merged = {}
            else:
                maps = [
                    outgoing[int(pred)]
                    for pred in block.predset
                    if int(pred) in allowed
                    and outgoing[int(pred)] is not None
                ]
                if not maps:
                    continue
                merged = dict(maps[0])
                for other in maps[1:]:
                    for reg in list(merged):
                        if (
                            reg not in other
                            or other[reg] != merged[reg]
                        ):
                            merged.pop(reg, None)
            new_out = self._forward_transfer(block, merged)
            if incoming[serial] == merged and outgoing[serial] == new_out:
                continue
            incoming[serial] = merged
            outgoing[serial] = new_out
            for successor in block.succset:
                successor = int(successor)
                if (
                    successor in allowed
                    and successor not in queued
                ):
                    pending.append(successor)
                    queued.add(successor)
        self.forward_in = incoming
        self.forward_out = outgoing

    def _forward_constant(self, block, before, reg, size):
        self._build_forward_constants()
        incoming = self.forward_in.get(block.serial)
        if incoming is None:
            return None
        env = self._forward_transfer(block, incoming, before)
        value = env.get(int(reg))
        return None if value is None else _u(value, size)

    def _resolve_mop(self, mop, block, before, incoming_pred, depth, seen):
        if not self.budget.consume() or depth > MAX_RESOLVE_DEPTH or mop is None:
            return None
        if mop.t == ida_hexrays.mop_n:
            return _u(mop.nnn.value, mop.size)
        if (
            mop.t == ida_hexrays.mop_a
            and mop.a.t == ida_hexrays.mop_v
        ):
            return _u(mop.a.g, mop.size)
        if mop.t == ida_hexrays.mop_d:
            return self._eval_definition(
                mop.d, block, incoming_pred, depth + 1, seen, mop.size
            )
        if mop.t != ida_hexrays.mop_r:
            return None
        return self._resolve_reg(
            int(mop.r),
            int(mop.size),
            block,
            before,
            incoming_pred,
            depth + 1,
            seen,
        )

    def _resolve_reg(
        self, reg, size, block, before, incoming_pred, depth, seen
    ):
        if not self.budget.consume() or depth > MAX_RESOLVE_DEPTH:
            return None
        key = (
            block.serial,
            reg,
            size,
            int(before.obj_id) if before is not None else 0,
            incoming_pred.serial if incoming_pred is not None else -1,
        )
        if key in self.memo:
            return self.memo[key]
        # A read before its own defining instruction is a different program
        # point from a read at block end. This matters for ARM64 Wn->Xn
        # extensions such as `xdu w8, x8`.
        cycle_key = (
            block.serial,
            reg,
            size,
            int(before.obj_id) if before is not None else 0,
        )
        if cycle_key in seen:
            return (
                self._forward_constant(
                    block, before, reg, size
                )
                if self.allowed_serials is not None
                else self._invariant_constant(reg, size)
            )
        seen = seen | {cycle_key}

        probe = ida_hexrays.mop_t()
        probe.make_reg(reg, size)
        for insn in reversed(_insns_before(block, before)):
            if _same_reg(insn.d, probe):
                value = self._eval_definition(
                    insn, block, incoming_pred, depth + 1, seen, size
                )
                self.memo[key] = value
                return value
            if (
                insn.opcode
                in (ida_hexrays.m_call, ida_hexrays.m_icall)
                and not self._call_preserves_reg(reg, size)
            ):
                self.memo[key] = None
                return None

        if incoming_pred is not None:
            if (
                self.allowed_serials is not None
                and incoming_pred.serial
                not in self.allowed_serials
            ):
                self.memo[key] = None
                return None
            value = self._resolve_reg(
                reg,
                size,
                incoming_pred,
                None,
                None,
                depth + 1,
                seen,
            )
            self.memo[key] = value
            return value

        forced = self.forced_predecessors.get(block.serial)
        if forced is not None:
            predecessor_serials = [int(forced)]
        else:
            predecessor_serials = [
                int(serial) for serial in block.predset
            ]
        predecessors = [
            self.mba.get_mblock(serial)
            for serial in predecessor_serials
            if (
                self.allowed_serials is None
                or serial in self.allowed_serials
            )
        ]
        if not predecessors:
            self.memo[key] = None
            return None

        values = set()
        for predecessor in predecessors:
            value = self._resolve_reg(
                reg,
                size,
                predecessor,
                None,
                None,
                depth + 1,
                seen,
            )
            if value is None:
                value = self._forward_constant(
                    block, before, reg, size
                )
                if value is None:
                    value = self._invariant_constant(reg, size)
                self.memo[key] = value
                return value
            values.add(value)
            if len(values) > 1:
                self.memo[key] = None
                return None
        value = next(iter(values)) if values else None
        self.memo[key] = value
        return value

    def _operand(
        self, mop, block, before, incoming_pred, depth, seen
    ):
        return self._resolve_mop(
            mop, block, before, incoming_pred, depth + 1, seen
        )

    def _eval_definition(
        self, insn, block, incoming_pred, depth, seen, output_size
    ):
        if not self.budget.consume() or depth > MAX_RESOLVE_DEPTH:
            return None
        opcode = insn.opcode
        if opcode == ida_hexrays.m_ldx:
            address = self._operand(
                insn.r,
                block,
                insn,
                incoming_pred,
                depth,
                seen,
            )
            if address is None:
                return None
            return _read_readonly_scalar(
                address, output_size
            )
        if opcode in (
            ida_hexrays.m_mov,
            ida_hexrays.m_xdu,
            ida_hexrays.m_xds,
            ida_hexrays.m_low,
        ):
            value = self._operand(
                insn.l, block, insn, incoming_pred, depth, seen
            )
            return None if value is None else _u(value, output_size)
        if opcode == ida_hexrays.m_high:
            value = self._operand(
                insn.l, block, insn, incoming_pred, depth, seen
            )
            if value is None:
                return None
            source_bits = max(int(insn.l.size), output_size) * 8
            return _u(value >> max(0, source_bits - output_size * 8), output_size)
        if opcode in self._BINARY:
            left = self._operand(
                insn.l, block, insn, incoming_pred, depth, seen
            )
            right = self._operand(
                insn.r, block, insn, incoming_pred, depth, seen
            )
            if left is None or right is None:
                return None
            try:
                value = self._BINARY[opcode](left, right)
            except (ArithmeticError, ValueError, OverflowError):
                return None
            return None if value is None else _u(value, output_size)
        if opcode == ida_hexrays.m_neg:
            value = self._operand(
                insn.l, block, insn, incoming_pred, depth, seen
            )
            return None if value is None else _u(-value, output_size)
        if opcode == ida_hexrays.m_bnot:
            value = self._operand(
                insn.l, block, insn, incoming_pred, depth, seen
            )
            return None if value is None else _u(~value, output_size)
        if opcode == ida_hexrays.m_lnot:
            value = self._operand(
                insn.l, block, insn, incoming_pred, depth, seen
            )
            return None if value is None else int(value == 0)
        return None


class ConstantSetResolver(ConstantResolver):
    """Bounded exact finite-set propagation across microcode phi merges."""

    def __init__(
        self,
        mba,
        deadline,
        allowed_serials=None,
        forced_predecessors=None,
    ):
        super().__init__(
            mba,
            deadline,
            allowed_serials,
            forced_predecessors,
        )
        self.set_memo = {}

    def resolve_for_edge(self, mop, block, before, incoming_pred):
        return self._resolve_mop_set(
            mop,
            block,
            before,
            incoming_pred,
            0,
            frozenset(),
        )

    @staticmethod
    def _singleton(value, size):
        return (
            None
            if value is None
            else frozenset((_u(value, size),))
        )

    def _resolve_mop_set(
        self, mop, block, before, incoming_pred, depth, seen
    ):
        if (
            not self.budget.consume()
            or depth > MAX_RESOLVE_DEPTH
            or mop is None
        ):
            return None
        if mop.t == ida_hexrays.mop_n:
            return frozenset((_u(mop.nnn.value, mop.size),))
        if (
            mop.t == ida_hexrays.mop_a
            and mop.a.t == ida_hexrays.mop_v
        ):
            return frozenset((_u(mop.a.g, mop.size),))
        if mop.t == ida_hexrays.mop_d:
            return self._eval_definition_set(
                mop.d,
                block,
                incoming_pred,
                depth + 1,
                seen,
                mop.size,
            )
        if mop.t != ida_hexrays.mop_r:
            return None
        return self._resolve_reg_set(
            int(mop.r),
            int(mop.size),
            block,
            before,
            incoming_pred,
            depth + 1,
            seen,
        )

    def _resolve_reg_set(
        self, reg, size, block, before, incoming_pred, depth, seen
    ):
        if not self.budget.consume() or depth > MAX_RESOLVE_DEPTH:
            return None
        key = (
            block.serial,
            reg,
            size,
            int(before.obj_id) if before is not None else 0,
            incoming_pred.serial if incoming_pred is not None else -1,
        )
        if key in self.set_memo:
            return self.set_memo[key]
        cycle_key = (
            block.serial,
            reg,
            size,
            int(before.obj_id) if before is not None else 0,
        )
        if cycle_key in seen:
            value = (
                self._forward_constant(
                    block, before, reg, size
                )
                if self.allowed_serials is not None
                else self._invariant_constant(reg, size)
            )
            return self._singleton(value, size)
        seen = seen | {cycle_key}

        probe = ida_hexrays.mop_t()
        probe.make_reg(reg, size)
        for insn in reversed(_insns_before(block, before)):
            if _same_reg(insn.d, probe):
                values = self._eval_definition_set(
                    insn,
                    block,
                    incoming_pred,
                    depth + 1,
                    seen,
                    size,
                )
                self.set_memo[key] = values
                return values
            if (
                insn.opcode
                in (ida_hexrays.m_call, ida_hexrays.m_icall)
                and not self._call_preserves_reg(reg, size)
            ):
                self.set_memo[key] = None
                return None

        if incoming_pred is not None:
            if (
                self.allowed_serials is not None
                and incoming_pred.serial
                not in self.allowed_serials
            ):
                self.set_memo[key] = None
                return None
            values = self._resolve_reg_set(
                reg,
                size,
                incoming_pred,
                None,
                None,
                depth + 1,
                seen,
            )
            self.set_memo[key] = values
            return values

        forced = self.forced_predecessors.get(block.serial)
        predecessor_serials = (
            [int(forced)]
            if forced is not None
            else [int(serial) for serial in block.predset]
        )
        predecessors = [
            self.mba.get_mblock(serial)
            for serial in predecessor_serials
            if (
                self.allowed_serials is None
                or serial in self.allowed_serials
            )
        ]
        if not predecessors:
            self.set_memo[key] = None
            return None

        merged = set()
        for predecessor in predecessors:
            values = self._resolve_reg_set(
                reg,
                size,
                predecessor,
                None,
                None,
                depth + 1,
                seen,
            )
            if values is None:
                self.set_memo[key] = None
                return None
            merged.update(values)
            if len(merged) > MAX_VALUE_SET_SIZE:
                self.set_memo[key] = None
                return None
        result = frozenset(merged) if merged else None
        self.set_memo[key] = result
        return result

    def _operand_set(
        self, mop, block, before, incoming_pred, depth, seen
    ):
        return self._resolve_mop_set(
            mop,
            block,
            before,
            incoming_pred,
            depth + 1,
            seen,
        )

    def _binary_set(self, operation, left, right, output_size):
        if left is None or right is None:
            return None
        result = set()
        for lhs in left:
            for rhs in right:
                try:
                    value = operation(lhs, rhs)
                except Exception:
                    return None
                if value is None:
                    return None
                result.add(_u(value, output_size))
                if len(result) > MAX_VALUE_SET_SIZE:
                    return None
        return frozenset(result)

    def _eval_definition_set(
        self, insn, block, incoming_pred, depth, seen, output_size
    ):
        if not self.budget.consume() or depth > MAX_RESOLVE_DEPTH:
            return None
        opcode = insn.opcode
        if opcode == ida_hexrays.m_ldx:
            addresses = self._operand_set(
                insn.r,
                block,
                insn,
                incoming_pred,
                depth,
                seen,
            )
            if addresses is None:
                return None
            result = set()
            for address in addresses:
                value = _read_readonly_scalar(
                    address, output_size
                )
                if value is None:
                    return None
                result.add(_u(value, output_size))
            return frozenset(result)
        if opcode in (
            ida_hexrays.m_mov,
            ida_hexrays.m_xdu,
            ida_hexrays.m_xds,
            ida_hexrays.m_low,
        ):
            values = self._operand_set(
                insn.l,
                block,
                insn,
                incoming_pred,
                depth,
                seen,
            )
            return (
                None
                if values is None
                else frozenset(
                    _u(value, output_size)
                    for value in values
                )
            )
        if opcode == ida_hexrays.m_high:
            values = self._operand_set(
                insn.l,
                block,
                insn,
                incoming_pred,
                depth,
                seen,
            )
            if values is None:
                return None
            source_bits = max(
                int(insn.l.size), output_size
            ) * 8
            shift = max(
                0, source_bits - output_size * 8
            )
            return frozenset(
                _u(value >> shift, output_size)
                for value in values
            )
        operation = self._BINARY.get(opcode)
        if operation is not None:
            return self._binary_set(
                operation,
                self._operand_set(
                    insn.l,
                    block,
                    insn,
                    incoming_pred,
                    depth,
                    seen,
                ),
                self._operand_set(
                    insn.r,
                    block,
                    insn,
                    incoming_pred,
                    depth,
                    seen,
                ),
                output_size,
            )
        values = self._operand_set(
            insn.l,
            block,
            insn,
            incoming_pred,
            depth,
            seen,
        )
        if values is None:
            return None
        if opcode == ida_hexrays.m_neg:
            return frozenset(
                _u(-value, output_size)
                for value in values
            )
        if opcode == ida_hexrays.m_bnot:
            return frozenset(
                _u(~value, output_size)
                for value in values
            )
        if opcode == ida_hexrays.m_lnot:
            return frozenset(
                int(value == 0) for value in values
            )
        return None


@dataclass
class JoinPlan:
    join_serial: int
    store_ea: int
    original_preds: tuple = ()
    edge_values: dict = field(default_factory=dict)
    edge_targets: dict = field(default_factory=dict)
    unresolved_edges: list = field(default_factory=list)
    reason: str = ""


@dataclass
class FunctionResult:
    function_ea: int
    function_name: str
    mcode_blocks: int
    state_slot: str = ""
    dispatcher_ea: int = 0
    dispatcher_serial: int = -1
    states: int = 0
    mapped_states: int = 0
    joins: int = 0
    resolved_edges: int = 0
    direct_rewrites: int = 0
    specialized_edges: int = 0
    selector_clones: int = 0
    selector_sources: int = 0
    arm_fanin_edges: int = 0
    residual_selector_edges: int = 0
    residual_join_edges: int = 0
    bridge_fanin_edges: int = 0
    recursive_fanin_edges: int = 0
    finite_selector_edges: int = 0
    finite_selector_blocks: int = 0
    localized_dispatcher_edges: int = 0
    localized_dispatcher_blocks: int = 0
    initial_edges: int = 0
    side_effect_loops: int = 0
    loop_traps: int = 0
    unresolved_edges: int = 0
    skipped_joins: int = 0
    dispatcher_reachable: bool = True
    cleanup_applied: bool = False
    cleanup_deferred: bool = False
    full_mode: bool = False
    elapsed_ms: int = 0
    audit_only: bool = True
    error: str = ""


def _replace_single_successor(block, old_serial, new_serial):
    if block.nsucc() != 1 or int(block.succset[0]) != old_serial:
        return False
    tail = block.tail
    if tail is not None and tail.opcode == ida_hexrays.m_goto:
        tail.l.make_blkref(new_serial)
    else:
        goto = ida_hexrays.minsn_t(block.end)
        goto.opcode = ida_hexrays.m_goto
        goto.l.make_blkref(new_serial)
        block.insert_into_block(goto, block.tail)
    block.succset[0] = new_serial
    block.mba.get_mblock(old_serial).predset._del(block.serial)
    block.mba.get_mblock(new_serial).predset.add_unique(block.serial)
    block.mark_lists_dirty()
    return True


def _set_copied_single_successor(block, target_serial):
    """Set a copied block's only edge without touching the original CFG."""
    tail = block.tail
    if tail is not None and tail.opcode == ida_hexrays.m_goto:
        tail.l.make_blkref(target_serial)
    else:
        goto = ida_hexrays.minsn_t(block.end)
        goto.opcode = ida_hexrays.m_goto
        goto.l.make_blkref(target_serial)
        block.insert_into_block(goto, block.tail)
    block.succset.clear()
    block.succset.add_unique(target_serial)
    block.mba.get_mblock(target_serial).predset.add_unique(block.serial)
    block.mark_lists_dirty()


def _reachable_blocks(mba, blocked=None):
    blocked = set(blocked or ())
    reachable = set()
    pending = [0]
    while pending:
        serial = pending.pop()
        if (
            serial in blocked
            or serial in reachable
            or serial < 0
            or serial >= mba.qty
        ):
            continue
        reachable.add(serial)
        block = mba.get_mblock(serial)
        pending.extend(int(value) for value in block.succset)
    return reachable


def _verify_mba(mba, stage):
    try:
        mba.verify(True)
    except Exception as exc:
        raise RuntimeError(
            "%s verify failed: %s"
            % (stage, str(exc) or exc.__class__.__name__)
        ) from exc


def _create_loop_trap(
    mba, anchor_ea, state_store=None, state=None
):
    """Insert one explicit infinite-loop block immediately before BLT_STOP."""
    trap = mba.insert_block(mba.qty - 1)
    # Hex-Rays rejects synthetic instructions with BADADDR at LOCOPT. Reuse
    # the function entry as a harmless provenance EA; the block is marked by
    # its synthetic self-loop, not by an original address range.
    anchor_ea = int(anchor_ea)
    trap.start = anchor_ea
    trap.end = anchor_ea + 4
    trap.type = ida_hexrays.BLT_1WAY
    anchor = None
    if state_store is not None and state is not None:
        # A goto-only self-loop can make Hex-Rays' late optimizer oscillate
        # on some large functions. Repeating the same private state-slot
        # write is semantically inert but keeps the loop non-empty.
        copied_store = ida_hexrays.minsn_t(state_store)
        copied_store.ea = anchor_ea
        copied_store.l.make_number(
            int(state) & 0xFFFFFFFF,
            max(1, int(state_store.l.size)),
        )
        trap.insert_into_block(copied_store, None)
        anchor = copied_store
    goto = ida_hexrays.minsn_t(anchor_ea)
    goto.opcode = ida_hexrays.m_goto
    goto.l.make_blkref(trap.serial)
    trap.insert_into_block(goto, anchor)
    trap.succset.add_unique(trap.serial)
    trap.predset.add_unique(trap.serial)
    trap.mark_lists_dirty()
    return trap


def _rewrite_initial_dispatcher_edge(
    mba, analysis, dispatcher
):
    if analysis.initial_state is None:
        return 0
    state = int(analysis.initial_state) & 0xFFFFFFFF
    targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    target = targets.get(state)
    if target is None:
        return 0
    reachable_without_dispatcher = _reachable_blocks(
        mba, {dispatcher.serial}
    )
    candidates = [
        mba.get_mblock(int(serial))
        for serial in list(dispatcher.predset)
        if int(serial) in reachable_without_dispatcher
    ]
    rewired = 0
    for predecessor in candidates:
        if (
            predecessor.nsucc() != 1
            or int(predecessor.succset[0])
            != dispatcher.serial
        ):
            continue
        effective_target = target
        if target == LOOP_TRAP_TARGET:
            effective_target = _create_loop_trap(
                mba, predecessor.end - 4
            ).serial
        else:
            _insert_state_liveout(
                predecessor, analysis, state
            )
        if _replace_single_successor(
            predecessor,
            dispatcher.serial,
            effective_target,
        ):
            rewired += 1
    return rewired


def _create_join_body_loop(mba, join, state_store):
    """Create a local infinite loop that preserves a self-state join body."""
    loop = mba.insert_block(mba.qty - 1)
    anchor_ea = max(int(join.start), int(join.end) - 4)
    loop.start = anchor_ea
    loop.end = anchor_ea + 4
    loop.type = ida_hexrays.BLT_1WAY
    anchor = None
    for original in _join_body(join, state_store):
        copied = ida_hexrays.minsn_t(original)
        copied.ea = anchor_ea
        loop.insert_into_block(copied, anchor)
        anchor = copied
    goto = ida_hexrays.minsn_t(anchor_ea)
    goto.opcode = ida_hexrays.m_goto
    goto.l.make_blkref(loop.serial)
    loop.insert_into_block(goto, anchor)
    loop.succset.add_unique(loop.serial)
    loop.predset.add_unique(loop.serial)
    loop.mark_lists_dirty()
    return loop


def _redirect_self_state_edge(
    mba,
    predecessor,
    join,
    state_store,
    analysis,
    state,
):
    """Replace pred->join->dispatcher->join with a body-preserving loop."""
    loop = _create_join_body_loop(mba, join, state_store)
    _insert_state_liveout(loop, analysis, state)
    return _replace_single_successor(
        predecessor, join.serial, loop.serial
    )


def _join_body(join, state_store):
    body = []
    for insn in _iter_insns(join):
        if _same_insn(insn, state_store):
            continue
        if _same_insn(insn, join.tail) and insn.opcode == ida_hexrays.m_goto:
            continue
        body.append(insn)
    return body


def _insert_state_liveout(block, analysis, state):
    """Materialize dispatcher-produced scratch constants before an edge."""
    if state is None:
        return 0
    registers = analysis.state_entry_regs.get(
        int(state) & 0xFFFFFFFF, {}
    )
    if not registers:
        return 0
    anchor = block.tail
    if anchor is not None and anchor.opcode == ida_hexrays.m_goto:
        anchor = anchor.prev
    inserted = 0
    for register, value in sorted(registers.items()):
        preg = ida_idp.str2reg(register)
        if preg < 0:
            continue
        mreg = ida_hexrays.reg2mreg(preg)
        if mreg < 0:
            continue
        copied = ida_hexrays.minsn_t(
            max(int(block.start), int(block.end) - 4)
        )
        copied.opcode = ida_hexrays.m_mov
        copied.l.make_number(int(value) & 0xFFFFFFFF, 4)
        copied.d.make_reg(int(mreg), 4)
        block.insert_into_block(copied, anchor)
        anchor = copied
        inserted += 1
    return inserted


def _specialize_edge(
    predecessor,
    join,
    state_store,
    target_serial,
    analysis,
    state,
):
    """
    Clone the join's real instructions into one single-successor predecessor.

    This is equivalent to edge-splitting for the common DP arm->join shape,
    without inserting thousands of microblocks into very large functions.
    """
    if predecessor.nsucc() != 1 or int(predecessor.succset[0]) != join.serial:
        return False
    body = _join_body(join, state_store)
    anchor = predecessor.tail
    if anchor is not None and anchor.opcode == ida_hexrays.m_goto:
        anchor = anchor.prev
    for original in body:
        copied = ida_hexrays.minsn_t(original)
        copied.ea = max(
            int(predecessor.start),
            int(predecessor.end) - 4,
        )
        predecessor.insert_into_block(copied, anchor)
        anchor = copied
    _insert_state_liveout(predecessor, analysis, state)
    return _replace_single_successor(
        predecessor, join.serial, target_serial
    )


def _collect_join_plans(mba, analysis, dispatcher, deadline):
    block_index = MicroBlockIndex(mba, dispatcher.serial)
    reachable = _reachable_blocks(mba)
    state_targets = {}
    for state, ea in analysis.state_to_ea.items():
        block = block_index.find(ea)
        if block is not None:
            state_targets[int(state) & 0xFFFFFFFF] = block.serial
    for state, ea in analysis.state_exit_ea.items():
        block = block_index.find(ea)
        if block is not None:
            state_targets[int(state) & 0xFFFFFFFF] = block.serial
    if REWRITE_LOOP_TRAPS:
        loop_states = set(analysis.state_loop_ea)
        loop_states.update(
            state
            for state, reason in analysis.state_reasons.items()
            if reason == "loop"
        )
        for state in loop_states:
            state_targets[int(state) & 0xFFFFFFFF] = LOOP_TRAP_TARGET

    resolver = ConstantResolver(mba, deadline)
    plans = []
    for pred_serial in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(pred_serial))
        state_stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(state_stores) != 1:
            continue
        store = state_stores[0]
        incoming = [
            mba.get_mblock(int(serial))
            for serial in list(join.predset)
            if int(serial) in reachable
        ]
        plan = JoinPlan(
            join.serial,
            int(store.ea),
            tuple(block.serial for block in incoming),
        )
        if not incoming:
            # Entry-like blocks are not expected, but resolving locally is safe.
            value = resolver.resolve_for_edge(store.l, join, store, None)
            if value is not None:
                value &= 0xFFFFFFFF
                plan.edge_values[join.serial] = value
                target = state_targets.get(value)
                if target is not None:
                    plan.edge_targets[join.serial] = target
                else:
                    plan.unresolved_edges.append(join.serial)
            plans.append(plan)
            continue
        for predecessor in incoming:
            value = resolver.resolve_for_edge(
                store.l, join, store, predecessor
            )
            if value is None:
                plan.unresolved_edges.append(predecessor.serial)
                continue
            value &= 0xFFFFFFFF
            plan.edge_values[predecessor.serial] = value
            target = state_targets.get(value)
            if target is None:
                plan.unresolved_edges.append(predecessor.serial)
            else:
                plan.edge_targets[predecessor.serial] = target
        plans.append(plan)
    return plans


def _arm_state_source(arm, state_value_mop):
    """Return the source selected by a simple mov/extend arm."""
    if state_value_mop.t != ida_hexrays.mop_r:
        return None
    probe = ida_hexrays.mop_t()
    probe.make_reg(int(state_value_mop.r), int(state_value_mop.size))
    for insn in reversed(list(_iter_insns(arm))):
        if not _same_reg(insn.d, probe):
            continue
        if insn.opcode in (
            ida_hexrays.m_mov,
            ida_hexrays.m_xdu,
            ida_hexrays.m_xds,
            ida_hexrays.m_low,
        ):
            return insn.l
        return None
    return None


def _selector_shape_from_merge(mba, merge, state_value_mop):
    """
    Recognize selector -> two tiny arms -> shared state-store join.

    DexProtector reuses some selector diamonds for many case predecessors.
    A normal reaching-definition merge intentionally returns unknown there;
    resolving each incoming selector edge separately recovers the constants.
    """
    arms = [
        mba.get_mblock(int(serial)) for serial in list(merge.predset)
    ]
    if len(arms) != 2:
        return None
    if any(arm.npred() != 1 or arm.nsucc() != 1 for arm in arms):
        return None
    selector_serials = {
        int(arm.predset[0]) for arm in arms
    }
    if len(selector_serials) != 1:
        return None
    selector = mba.get_mblock(next(iter(selector_serials)))
    if (
        selector.nsucc() != 2
        or selector.tail is None
        # copy_block() is verifier-safe for generic m_jcnd diamonds. Keep
        # specialized m_jnz/m_jz/... in place and handle their arms with the
        # residual selector pass instead of cloning the jump instruction.
        or selector.tail.opcode != ida_hexrays.m_jcnd
        or selector.npred() == 0
        or selector.npred() > MAX_SHARED_SELECTOR_PREDS
    ):
        return None
    sources = [
        _arm_state_source(arm, state_value_mop) for arm in arms
    ]
    if any(source is None for source in sources):
        return None
    return selector, arms, sources


def _shared_selector_shapes(mba, join, state_store):
    """
    Return direct and one-level nested selector shapes feeding STATE_STORE.

    The nested form is:

        selector -> arms -> value-merge -> state-store join
    """
    result = []
    direct = _selector_shape_from_merge(
        mba, join, state_store.l
    )
    if direct is not None:
        selector, arms, sources = direct
        result.append((selector, arms, sources, None))

    for bridge_serial in list(join.predset):
        bridge = mba.get_mblock(int(bridge_serial))
        if (
            bridge.nsucc() != 1
            or int(bridge.succset[0]) != join.serial
        ):
            continue
        nested = _selector_shape_from_merge(
            mba, bridge, state_store.l
        )
        if nested is None:
            continue
        selector, arms, sources = nested
        result.append((selector, arms, sources, bridge))
    return result


def _discover_shared_selector_values(
    mba, analysis, dispatcher, deadline
):
    resolver = ConstantResolver(mba, deadline)
    values = set()
    shapes = 0
    for pred_serial in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(pred_serial))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        for selector, _arms, sources, _bridge in (
            _shared_selector_shapes(mba, join, stores[0])
        ):
            shapes += 1
            for source_pred_serial in list(selector.predset):
                source_pred = mba.get_mblock(int(source_pred_serial))
                for source in sources:
                    value = resolver.resolve_for_edge(
                        source,
                        selector,
                        selector.tail,
                        source_pred,
                    )
                    if value is not None:
                        values.add(int(value) & 0xFFFFFFFF)
    return {"shapes": shapes, "values": values}


def _microcode_state_targets(mba, analysis, dispatcher):
    block_index = MicroBlockIndex(mba, dispatcher.serial)
    targets = {}
    for state, ea in analysis.state_to_ea.items():
        block = block_index.find(ea)
        if block is not None:
            targets[int(state) & 0xFFFFFFFF] = block.serial
    for state, ea in analysis.state_exit_ea.items():
        block = block_index.find(ea)
        if block is not None:
            targets[int(state) & 0xFFFFFFFF] = block.serial
    if REWRITE_LOOP_TRAPS:
        loop_states = set(analysis.state_loop_ea)
        loop_states.update(
            state
            for state, reason in analysis.state_reasons.items()
            if reason == "loop"
        )
        for state in loop_states:
            targets[int(state) & 0xFFFFFFFF] = LOOP_TRAP_TARGET
    return targets


def _collect_shared_selector_plans(
    mba, analysis, dispatcher, deadline
):
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    resolver = ConstantResolver(mba, deadline)
    plans = []
    for pred_serial in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(pred_serial))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for selector, arms, sources, bridge in (
            _shared_selector_shapes(mba, join, state_store)
        ):
            branch_serial = int(selector.tail.d.b)
            if arms[0].serial == branch_serial:
                branch_arm, branch_source = arms[0], sources[0]
                fall_arm, fall_source = arms[1], sources[1]
            elif arms[1].serial == branch_serial:
                branch_arm, branch_source = arms[1], sources[1]
                fall_arm, fall_source = arms[0], sources[0]
            else:
                continue

            groups = {}
            unresolved = []
            for source_pred_serial in list(selector.predset):
                source_pred = mba.get_mblock(
                    int(source_pred_serial)
                )
                if (
                    source_pred.nsucc() != 1
                    or int(source_pred.succset[0])
                    != selector.serial
                ):
                    unresolved.append(source_pred.serial)
                    continue
                fall_value = resolver.resolve_for_edge(
                    fall_source,
                    selector,
                    selector.tail,
                    source_pred,
                )
                branch_value = resolver.resolve_for_edge(
                    branch_source,
                    selector,
                    selector.tail,
                    source_pred,
                )
                if fall_value is None or branch_value is None:
                    unresolved.append(source_pred.serial)
                    continue
                fall_target = state_targets.get(
                    int(fall_value) & 0xFFFFFFFF
                )
                branch_target = state_targets.get(
                    int(branch_value) & 0xFFFFFFFF
                )
                if fall_target is None or branch_target is None:
                    unresolved.append(source_pred.serial)
                    continue
                groups.setdefault(
                    (
                        fall_target,
                        branch_target,
                        int(fall_value) & 0xFFFFFFFF,
                        int(branch_value) & 0xFFFFFFFF,
                    ),
                    [],
                ).append(source_pred.serial)
            if groups:
                plans.append(
                    {
                        "join": join.serial,
                        "state_store_ea": int(state_store.ea),
                        "selector": selector.serial,
                        "fall_arm": fall_arm.serial,
                        "branch_arm": branch_arm.serial,
                        "bridge": (
                            bridge.serial
                            if bridge is not None
                            else None
                        ),
                        "groups": groups,
                        "unresolved": unresolved,
                    }
                )
    return plans


def _copy_join_body_to_arm(
    arm_copy, join, state_store, bridge=None
):
    anchor = arm_copy.tail
    if anchor is not None and anchor.opcode == ida_hexrays.m_goto:
        anchor = anchor.prev
    originals = []
    if bridge is not None:
        for insn in _iter_insns(bridge):
            if (
                _same_insn(insn, bridge.tail)
                and insn.opcode == ida_hexrays.m_goto
            ):
                continue
            originals.append(insn)
    originals.extend(_join_body(join, state_store))
    for original in originals:
        copied = ida_hexrays.minsn_t(original)
        copied.ea = max(
            int(arm_copy.start),
            int(arm_copy.end) - 4,
        )
        arm_copy.insert_into_block(copied, anchor)
        anchor = copied


def _clone_selector_group(
    mba,
    analysis,
    selector,
    fall_arm,
    branch_arm,
    bridge,
    join,
    state_store,
    source_serials,
    fall_target,
    branch_target,
    fall_state,
    branch_state,
):
    selector_copy = mba.copy_block(selector, mba.qty - 1)
    fall_copy = mba.copy_block(fall_arm, mba.qty - 1)
    branch_copy = mba.copy_block(branch_arm, mba.qty - 1)

    # copy_block()/insertion can leave a synthetic fallthrough predecessor
    # on BLT_STOP even though the documented CFG lists are not fixed. Scrub
    # every copied serial from all predecessor lists before wiring the clone.
    for copied_block in (selector_copy, fall_copy, branch_copy):
        for serial in range(mba.qty):
            block = mba.get_mblock(serial)
            if block.predset.has(copied_block.serial):
                block.predset._del(copied_block.serial)
        copied_block.predset.clear()
        copied_block.succset.clear()

    selector_copy.succset.add_unique(fall_copy.serial)
    selector_copy.succset.add_unique(branch_copy.serial)
    selector_copy.tail.d.make_blkref(branch_copy.serial)
    selector_copy.mark_lists_dirty()

    for arm_copy in (fall_copy, branch_copy):
        arm_copy.predset.add_unique(selector_copy.serial)
    _copy_join_body_to_arm(
        fall_copy, join, state_store, bridge
    )
    _copy_join_body_to_arm(
        branch_copy, join, state_store, bridge
    )
    _insert_state_liveout(
        fall_copy, analysis, fall_state
    )
    _insert_state_liveout(
        branch_copy, analysis, branch_state
    )
    if fall_target == LOOP_TRAP_TARGET:
        fall_target = _create_loop_trap(
            mba,
            fall_arm.start,
            state_store,
            fall_state,
        ).serial
    if branch_target == LOOP_TRAP_TARGET:
        branch_target = _create_loop_trap(
            mba,
            branch_arm.start,
            state_store,
            branch_state,
        ).serial
    _set_copied_single_successor(fall_copy, fall_target)
    _set_copied_single_successor(branch_copy, branch_target)

    rewired = 0
    for source_serial in source_serials:
        source = mba.get_mblock(source_serial)
        if _replace_single_successor(
            source, selector.serial, selector_copy.serial
        ):
            rewired += 1
    return rewired


def _specialize_private_selector_group(
    mba,
    analysis,
    fall_arm,
    branch_arm,
    bridge,
    join,
    state_store,
    fall_target,
    branch_target,
    fall_state,
    branch_state,
):
    """Specialize a selector used by only one resolved source group in place."""
    targets = [fall_target, branch_target]
    states = [fall_state, branch_state]
    arms = [fall_arm, branch_arm]
    changed = 0
    for index, arm in enumerate(arms):
        if arm.nsucc() != 1:
            continue
        target = targets[index]
        if target == LOOP_TRAP_TARGET:
            target = _create_loop_trap(
                mba,
                arm.start,
                state_store,
                states[index],
            ).serial
        old_target = int(arm.succset[0])
        _copy_join_body_to_arm(
            arm, join, state_store, bridge
        )
        _insert_state_liveout(
            arm, analysis, states[index]
        )
        if _replace_single_successor(
            arm, old_target, target
        ):
            changed += 1
    return changed


def _copy_block_body_before_terminal(
    destination, source, skip_insn=None
):
    anchor = destination.tail
    if anchor is not None and anchor.opcode == ida_hexrays.m_goto:
        anchor = anchor.prev
    for original in _iter_insns(source):
        if skip_insn is not None and _same_insn(
            original, skip_insn
        ):
            continue
        if (
            _same_insn(original, source.tail)
            and original.opcode == ida_hexrays.m_goto
        ):
            continue
        copied = ida_hexrays.minsn_t(original)
        # Keep instruction provenance monotonic inside DESTINATION. Hex-Rays
        # rejects a far-backward EA copied from a shared join into a later
        # case block even when the CFG itself is consistent.
        copied.ea = max(
            int(destination.start),
            int(destination.end) - 4,
        )
        destination.insert_into_block(copied, anchor)
        anchor = copied


def _apply_recursive_fanin_specialization(
    mba, analysis, dispatcher, deadline, max_edges=512
):
    """
    Split a straight-line fan-in chain at the first path-proven state value.

    ConstantResolver normally merges every predecessor of an intermediate
    bridge. Here each traversed edge is forced explicitly, which is a bounded
    form of path-sensitive symbolic execution. All skipped bridge/join
    instructions are copied onto the selected source edge before redirecting
    it, so side effects remain in their original order.
    """
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    rewired = 0

    for join_serial in list(dispatcher.predset):
        if (
            time.monotonic() > deadline
            or (max_edges and rewired >= max_edges)
        ):
            break
        join = mba.get_mblock(int(join_serial))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(
                insn, analysis.state_mcode_key
            )
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        join_body_size = len(_join_body(join, state_store))

        for direct_serial in list(join.predset):
            if (
                time.monotonic() > deadline
                or (max_edges and rewired >= max_edges)
            ):
                break
            direct_serial = int(direct_serial)
            if direct_serial not in allowed:
                continue
            direct = mba.get_mblock(direct_serial)
            if (
                direct.nsucc() != 1
                or int(direct.succset[0]) != join.serial
            ):
                continue

            def walk(
                current,
                chain,
                forced,
                depth,
                body_size,
                seen,
            ):
                nonlocal rewired
                if (
                    depth > MAX_RECURSIVE_FANIN_DEPTH
                    or body_size + join_body_size
                    > MAX_RECURSIVE_FANIN_INSNS
                    or time.monotonic() > deadline
                    or (max_edges and rewired >= max_edges)
                ):
                    return
                for source_serial in list(current.predset):
                    if (
                        time.monotonic() > deadline
                        or (max_edges and rewired >= max_edges)
                    ):
                        return
                    source_serial = int(source_serial)
                    if (
                        source_serial not in allowed
                        or source_serial in seen
                        or source_serial == 0
                    ):
                        continue
                    source = mba.get_mblock(source_serial)
                    if (
                        source.nsucc() != 1
                        or int(source.succset[0])
                        != current.serial
                    ):
                        continue
                    path_forced = dict(forced)
                    path_forced[current.serial] = (
                        source.serial
                    )
                    value = ConstantResolver(
                        mba,
                        deadline,
                        allowed,
                        path_forced,
                    ).resolve_for_edge(
                        state_store.l,
                        join,
                        state_store,
                        direct,
                    )
                    if value is not None:
                        value = int(value) & 0xFFFFFFFF
                        target = state_targets.get(value)
                        if target is None or target in (
                            source.serial,
                            current.serial,
                            join.serial,
                        ):
                            continue
                        if target == LOOP_TRAP_TARGET:
                            target = _create_loop_trap(
                                mba,
                                state_store.ea,
                                state_store,
                                value,
                            ).serial
                        for bridge in chain:
                            _copy_block_body_before_terminal(
                                source, bridge
                            )
                        _copy_block_body_before_terminal(
                            source, join, state_store
                        )
                        _insert_state_liveout(
                            source, analysis, value
                        )
                        if _replace_single_successor(
                            source,
                            current.serial,
                            target,
                        ):
                            rewired += 1
                        continue

                    current_insns = sum(
                        1 for _insn in _iter_insns(source)
                    )
                    walk(
                        source,
                        [source] + chain,
                        path_forced,
                        depth + 1,
                        body_size + current_insns,
                        seen | {source_serial},
                    )

            direct_insns = sum(
                1 for _insn in _iter_insns(direct)
            )
            walk(
                direct,
                [direct],
                {},
                1,
                direct_insns,
                {direct.serial, join.serial},
            )
    if rewired:
        mba.mark_chains_dirty()
    return rewired


def _discover_recursive_fanin_values(
    mba, analysis, dispatcher, deadline
):
    """Recover constants exposed only after forcing several fan-in edges."""
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    values = set()
    visited_paths = 0
    max_paths = 4096
    for join_serial in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(join_serial))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(
                insn, analysis.state_mcode_key
            )
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for direct_serial in list(join.predset):
            direct_serial = int(direct_serial)
            if direct_serial not in allowed:
                continue
            direct = mba.get_mblock(direct_serial)
            if (
                direct.nsucc() != 1
                or int(direct.succset[0]) != join.serial
            ):
                continue

            def walk(current, forced, depth, seen):
                nonlocal visited_paths
                if (
                    depth > MAX_RECURSIVE_FANIN_DEPTH
                    or visited_paths >= max_paths
                    or time.monotonic() > deadline
                ):
                    return
                for source_serial in list(current.predset):
                    source_serial = int(source_serial)
                    if (
                        source_serial not in allowed
                        or source_serial in seen
                    ):
                        continue
                    source = mba.get_mblock(source_serial)
                    if (
                        source.nsucc() != 1
                        or int(source.succset[0])
                        != current.serial
                    ):
                        continue
                    visited_paths += 1
                    path_forced = dict(forced)
                    path_forced[current.serial] = (
                        source.serial
                    )
                    value = ConstantResolver(
                        mba,
                        deadline,
                        allowed,
                        path_forced,
                    ).resolve_for_edge(
                        state_store.l,
                        join,
                        state_store,
                        direct,
                    )
                    if value is not None:
                        values.add(
                            int(value) & 0xFFFFFFFF
                        )
                    walk(
                        source,
                        path_forced,
                        depth + 1,
                        seen | {source_serial},
                    )

            walk(
                direct,
                {},
                1,
                {direct.serial, join.serial},
            )
    return values


def _find_state_load_template(
    mba, analysis, dispatcher
):
    """Find a dispatcher instruction that loads the flattened state."""
    def find_state_mop(mop):
        if mop is None:
            return None
        if (
            mop.t == ida_hexrays.mop_S
            and _address_key(mop)
            == analysis.state_mcode_key
        ):
            return mop
        if mop.t != ida_hexrays.mop_d:
            return None
        expression = mop.d
        for child in (
            expression.l,
            expression.r,
            expression.d,
        ):
            found = find_state_mop(child)
            if found is not None:
                return found
        return None

    pending = [int(dispatcher.serial)]
    seen = set()
    while pending and len(seen) < 256:
        serial = int(pending.pop(0))
        if serial in seen:
            continue
        seen.add(serial)
        block = mba.get_mblock(serial)
        for insn in _iter_insns(block):
            if (
                insn.opcode == ida_hexrays.m_ldx
                and _address_key(insn.r)
                == analysis.state_mcode_key
                and insn.d.t == ida_hexrays.mop_r
            ):
                return insn
            if (
                insn.opcode == ida_hexrays.m_mov
                and _address_key(insn.l)
                == analysis.state_mcode_key
                and insn.d.t == ida_hexrays.mop_r
            ):
                return insn
            state_mop = None
            for operand in (insn.l, insn.r):
                state_mop = find_state_mop(operand)
                if state_mop is not None:
                    break
            if (
                state_mop is not None
                and insn.d.t == ida_hexrays.mop_r
            ):
                load = ida_hexrays.minsn_t(insn.ea)
                load.opcode = (
                    ida_hexrays.m_xdu
                    if int(insn.d.size)
                    > int(state_mop.size)
                    else ida_hexrays.m_mov
                )
                load.l.assign(state_mop)
                load.d.assign(insn.d)
                return load
        pending.extend(int(value) for value in block.succset)
    return None


def _synthesize_state_load_from_store(mba, analysis, dispatcher):
    """Fallback load template for a memory-slot state machine.

    When the dispatcher reads the state through a decode expression
    (e.g. ``xdu(([x19+off] ^ k1) + k2)``) there is no standalone ``ldx``/``mov``
    for _find_state_load_template to key on, so it returns None and the exact
    finite-state selector never runs.

    The recovered state map is keyed on the *raw* stored value (verified: the
    finite value sets resolved from the store match state_targets), so a plain
    raw reload of the slot is a correct comparison source. Build
    ``ldx <reg>, <seg>, <addr>`` straight from a dispatcher-predecessor state
    store ``stx <value>, <seg>, <addr>`` (m_stx operands are l=value, r=seg,
    d=addr). The destination reuses the store's value register, mirroring how
    the dispatcher itself uses a scratch register for the loaded state; per-case
    live-outs are re-materialized separately by _insert_state_liveout.
    """
    reachable = _reachable_blocks(mba)
    for pred_serial in list(dispatcher.predset):
        if int(pred_serial) not in reachable:
            continue
        join = mba.get_mblock(int(pred_serial))
        for insn in _iter_insns(join):
            if not _is_state_store(insn, analysis.state_mcode_key):
                continue
            if (
                insn.opcode != ida_hexrays.m_stx
                or insn.l.t != ida_hexrays.mop_r
            ):
                continue
            load = ida_hexrays.minsn_t(int(insn.ea))
            load.opcode = ida_hexrays.m_ldx
            load.l.assign(insn.r)  # segment / selector
            load.r.assign(insn.d)  # address expression (matches state slot)
            load.d.make_reg(int(insn.l.r), int(insn.l.size))
            return load
    return None


def _create_finite_state_selector(
    mba,
    analysis,
    dispatcher,
    states,
    state_targets,
    anchor_ea,
    load_template,
):
    """Build an exact compact selector for a proven finite state set."""
    ordered = sorted(
        int(state) & 0xFFFFFFFF for state in states
    )
    if not ordered:
        return None, 0
    selectors = []
    actions = []
    created = []
    anchor_ea = int(anchor_ea)
    for index, _state in enumerate(ordered):
        if index < len(ordered) - 1:
            selector = mba.insert_block(mba.qty - 1)
            selector.start = anchor_ea
            selector.end = anchor_ea + 4
            selector.type = ida_hexrays.BLT_2WAY
            selectors.append(selector)
            created.append(selector)
        action = mba.insert_block(mba.qty - 1)
        action.start = anchor_ea
        action.end = anchor_ea + 4
        action.type = ida_hexrays.BLT_1WAY
        actions.append(action)
        created.append(action)

    for index, state in enumerate(ordered):
        target = state_targets[state]
        if target == LOOP_TRAP_TARGET:
            target = _create_loop_trap(
                mba, anchor_ea, None, state
            ).serial
        action = actions[index]
        _set_copied_single_successor(action, target)
        _insert_state_liveout(
            action, analysis, state
        )

        if index >= len(selectors):
            continue
        selector = selectors[index]
        copied_load = ida_hexrays.minsn_t(
            load_template
        )
        copied_load.ea = anchor_ea
        selector.insert_into_block(copied_load, None)
        next_block = (
            selectors[index + 1]
            if index + 1 < len(selectors)
            else actions[-1]
        )
        branch = ida_hexrays.minsn_t(anchor_ea)
        branch.opcode = ida_hexrays.m_jnz
        branch.l.assign(copied_load.d)
        branch.r.make_number(
            state,
            max(1, int(copied_load.d.size)),
        )
        branch.d.make_blkref(next_block.serial)
        selector.insert_into_block(branch, copied_load)
        selector.succset.add_unique(action.serial)
        selector.succset.add_unique(next_block.serial)
        action.predset.add_unique(selector.serial)
        next_block.predset.add_unique(selector.serial)
        selector.mark_lists_dirty()

    entry = (
        selectors[0] if selectors else actions[0]
    )
    mba.mark_chains_dirty()
    return entry, len(created)


def _apply_finite_state_selector_specialization(
    mba, analysis, dispatcher, deadline, allow_synth=False
):
    """
    Replace a dynamic finite-state join with a compact exact selector.

    Unlike target guessing, ConstantSetResolver proves the complete value set
    across every reachable predecessor. The selector compares the stored
    runtime value and preserves dispatcher live-outs per selected state.
    """
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    load_template = _find_state_load_template(
        mba, analysis, dispatcher
    )
    if load_template is None and allow_synth:
        # Memory-slot state whose dispatcher load is buried in a decode
        # expression: synthesize a raw reload template. Gated (allow_synth) so
        # only allowlisted, real-F5-confirmed functions get this broadening.
        load_template = _synthesize_state_load_from_store(
            mba, analysis, dispatcher
        )
    if load_template is None:
        return 0, 0
    rewired = 0
    created_blocks = 0
    for join_serial in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join_serial = int(join_serial)
        if join_serial not in allowed:
            continue
        join = mba.get_mblock(join_serial)
        if (
            join.nsucc() != 1
            or int(join.succset[0]) != dispatcher.serial
        ):
            continue
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(
                insn, analysis.state_mcode_key
            )
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        resolver = ConstantSetResolver(
            mba, deadline, allowed
        )
        for pred_serial in list(join.predset):
            pred_serial = int(pred_serial)
            if pred_serial not in allowed:
                continue
            predecessor = mba.get_mblock(pred_serial)
            if (
                predecessor.serial == 0
                or predecessor.nsucc() != 1
                or int(predecessor.succset[0])
                != join.serial
            ):
                continue
            edge_values = resolver.resolve_for_edge(
                state_store.l,
                join,
                state_store,
                predecessor,
            )
            if (
                edge_values is None
                or not edge_values
                or len(edge_values) > MAX_VALUE_SET_SIZE
            ):
                continue
            edge_states = {
                int(value) & 0xFFFFFFFF
                for value in edge_values
            }
            if (
                any(
                    state not in state_targets
                    for state in edge_states
                )
                or any(
                    state_targets[state]
                    in (
                        predecessor.serial,
                        join.serial,
                        dispatcher.serial,
                    )
                    for state in edge_states
                )
            ):
                continue
            if len(edge_states) == 1:
                state = next(iter(edge_states))
                target = state_targets[state]
                if target == LOOP_TRAP_TARGET:
                    target = _create_loop_trap(
                        mba,
                        state_store.ea,
                        state_store,
                        state,
                    ).serial
                if _specialize_edge(
                    predecessor,
                    join,
                    state_store,
                    target,
                    analysis,
                    state,
                ):
                    rewired += 1
                continue

            entry, block_count = (
                _create_finite_state_selector(
                    mba,
                    analysis,
                    dispatcher,
                    edge_states,
                    state_targets,
                    state_store.ea,
                    load_template,
                )
            )
            if entry is None:
                continue
            _copy_block_body_before_terminal(
                predecessor, join
            )
            if _replace_single_successor(
                predecessor,
                join.serial,
                entry.serial,
            ):
                rewired += 1
                created_blocks += block_count

        if join.serial not in _reachable_blocks(
            mba, {dispatcher.serial}
        ):
            continue
        values = ConstantSetResolver(
            mba, deadline, allowed
        ).resolve_for_edge(
            state_store.l,
            join,
            state_store,
            None,
        )
        if (
            values is None
            or len(values) < 2
            or len(values) > MAX_VALUE_SET_SIZE
            or any(
                (int(value) & 0xFFFFFFFF)
                not in state_targets
                for value in values
            )
        ):
            continue
        normalized = {
            int(value) & 0xFFFFFFFF
            for value in values
        }
        entry, block_count = (
            _create_finite_state_selector(
                mba,
                analysis,
                dispatcher,
                normalized,
                state_targets,
                state_store.ea,
                load_template,
            )
        )
        if entry is None:
            continue
        if _replace_single_successor(
            join, dispatcher.serial, entry.serial
        ):
            rewired += 1
            created_blocks += block_count
    if rewired:
        mba.mark_chains_dirty()
    return rewired, created_blocks


def _snapshot_residual_value_sets(
    mba, analysis, dispatcher, deadline, only_joins=None
):
    """Resolve each dispatcher-join's finite state set on the *pristine* graph.

    The rewriting passes mutate the CFG into a shape where the residual joins'
    state values can no longer be resolved (clones, NOP'd stores, redirected
    arms). So we resolve here -- before any rewriting -- and key the result by
    the state-store EA, which is stable across all later graph surgery. Only
    joins with unresolved first-pass edges are considered, so the snapshot cost
    stays off the already-clean functions.
    """
    reachable = _reachable_blocks(mba)
    state_targets = _microcode_state_targets(mba, analysis, dispatcher)
    snapshot = {}
    for pred_serial in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        pred_serial = int(pred_serial)
        if only_joins is not None and pred_serial not in only_joins:
            continue
        join = mba.get_mblock(pred_serial)
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        store = stores[0]
        values = ConstantSetResolver(
            mba, deadline, reachable
        ).resolve_for_edge(store.l, join, store, None)
        if (
            values is None
            or not values
            or len(values) > MAX_VALUE_SET_SIZE
        ):
            continue
        normalized = frozenset(
            int(value) & 0xFFFFFFFF for value in values
        )
        if all(state in state_targets for state in normalized):
            snapshot[int(store.ea)] = normalized
    return snapshot


def _apply_residual_finite_selector(
    mba, analysis, dispatcher, deadline, snapshot
):
    """Additive residual pass for joins the excl-scoped selector cannot reach.

    _apply_finite_state_selector_specialization resolves state values with the
    dispatcher removed from the allowed set, so joins that remain reachable only
    *through* the dispatcher (the still-flattened residual region) never
    resolve. Here we use the pristine-graph value-set snapshot (keyed by store
    EA) and, for memory-slot state whose dispatcher load is buried in a decode
    expression, synthesize a raw reload template. A finite, fully state-mapped
    value set is turned into a compact exact selector; a proven single value is
    redirected directly.

    This only does work while the dispatcher is still reachable (residual joins
    exist), so fully-deflattened functions -- the 196 already-edge-exact ones --
    are a strict no-op here. Every incoming state edge is proven, never guessed;
    join side effects and dispatcher live-outs are preserved.
    """
    if not snapshot:
        return 0, 0
    reachable = _reachable_blocks(mba)
    if dispatcher.serial not in reachable:
        return 0, 0
    state_targets = _microcode_state_targets(mba, analysis, dispatcher)
    load_template = _find_state_load_template(mba, analysis, dispatcher)
    if load_template is None:
        load_template = _synthesize_state_load_from_store(
            mba, analysis, dispatcher
        )
    if load_template is None:
        return 0, 0
    rewired = 0
    created_blocks = 0
    for join_serial in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join_serial = int(join_serial)
        if join_serial not in reachable:
            continue
        join = mba.get_mblock(join_serial)
        if (
            join.nsucc() != 1
            or int(join.succset[0]) != dispatcher.serial
        ):
            continue
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        cached = snapshot.get(int(state_store.ea))
        if not cached:
            continue
        normalized = {int(value) & 0xFFFFFFFF for value in cached}
        if any(state not in state_targets for state in normalized):
            continue
        if any(
            state_targets[state] in (join.serial, dispatcher.serial)
            for state in normalized
        ):
            continue
        if len(normalized) == 1:
            state = next(iter(normalized))
            target = state_targets[state]
            if target == LOOP_TRAP_TARGET:
                target = _create_loop_trap(
                    mba, state_store.ea, state_store, state
                ).serial
            else:
                _insert_state_liveout(join, analysis, state)
            join.make_nop(state_store)
            if _replace_single_successor(
                join, dispatcher.serial, target
            ):
                rewired += 1
            continue
        entry, block_count = _create_finite_state_selector(
            mba,
            analysis,
            dispatcher,
            normalized,
            state_targets,
            state_store.ea,
            load_template,
        )
        if entry is None:
            continue
        if _replace_single_successor(
            join, dispatcher.serial, entry.serial
        ):
            rewired += 1
            created_blocks += block_count
    if rewired:
        mba.mark_chains_dirty()
    return rewired, created_blocks


def _dispatcher_region_boundary(
    block,
    dispatcher_serial,
    case_targets,
    case_eas,
    stop_serial,
):
    serial = int(block.serial)
    if serial == dispatcher_serial:
        return False
    if serial == stop_serial or serial in case_targets:
        return True
    if any(
        int(block.start) <= int(ea) < int(block.end)
        for ea in case_eas
    ):
        return True
    if (
        block.nsucc() == 1
        and int(block.succset[0]) == serial
    ):
        return True
    for insn in _iter_insns(block):
        if insn.opcode in (
            ida_hexrays.m_call,
            ida_hexrays.m_icall,
            ida_hexrays.m_stx,
        ):
            return True
        if (
            insn.opcode == ida_hexrays.m_mov
            and insn.d.t == ida_hexrays.mop_S
        ):
            return True
    return False


def _collect_dispatcher_region(
    mba, analysis, dispatcher
):
    """
    Collect the side-effect-free decision DAG rooted at DISPATCHER.

    Known case entries, side-effecting blocks, local traps and BLT_STOP are
    external leaves. The region can therefore be cloned without copying any
    protected case body or guessing a dynamic state value.
    """
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    case_targets = {
        int(serial)
        for serial in state_targets.values()
        if int(serial) >= 0
    }
    case_eas = {
        int(ea)
        for mapping in (
            analysis.state_to_ea,
            analysis.state_exit_ea,
        )
        for ea in mapping.values()
    }
    pending = [int(dispatcher.serial)]
    region = set()
    while pending:
        serial = int(pending.pop())
        if serial in region:
            continue
        if serial < 0 or serial >= mba.qty:
            return None
        block = mba.get_mblock(serial)
        if _dispatcher_region_boundary(
            block,
            dispatcher.serial,
            case_targets,
            case_eas,
            mba.qty - 1,
        ):
            continue
        if (
            block.nsucc() > 2
            or (
                block.nsucc() == 2
                and not _is_conditional_jump(block.tail)
            )
        ):
            return None
        region.add(serial)
        if len(region) > MAX_LOCALIZED_DISPATCH_BLOCKS:
            return None
        pending.extend(int(value) for value in block.succset)
    return region or None


def _localize_residual_dispatcher(
    mba, analysis, dispatcher
):
    """
    Route all remaining central-dispatcher entries through one exact private
    copy of its decision DAG.

    This fallback preserves every original comparison for dynamic or
    call-clobbered states. It only removes the shared flattened-loop
    backbone, allowing Hex-Rays to structure the local decision region.
    """
    reachable = _reachable_blocks(mba)
    incoming = [
        mba.get_mblock(int(serial))
        for serial in list(dispatcher.predset)
        if int(serial) in reachable
    ]
    if not incoming or any(
        block.nsucc() != 1
        or int(block.succset[0]) != dispatcher.serial
        for block in incoming
    ):
        return 0, 0

    region = _collect_dispatcher_region(
        mba, analysis, dispatcher
    )
    if not region:
        return 0, 0

    originals = {
        serial: mba.get_mblock(serial)
        for serial in sorted(region)
    }
    # Validate every conditional before mutating the disposable MBA.
    for original in originals.values():
        if original.nsucc() != 2:
            continue
        branch = int(original.tail.d.b)
        successors = [int(value) for value in original.succset]
        if (
            branch not in successors
            or len(
                [
                    successor
                    for successor in successors
                    if successor != branch
                ]
            )
            != 1
        ):
            return 0, 0

    copies = {}
    fallthroughs = {}
    created = []
    # A two-way microblock requires its false edge to be the physically next
    # block. Insert a private goto trampoline immediately after every
    # conditional copy so arbitrary original layouts remain verifier-correct.
    for serial, original in originals.items():
        copied = mba.copy_block(original, mba.qty - 1)
        copies[serial] = copied
        created.append(copied)
        if original.nsucc() == 2:
            trampoline = mba.insert_block(mba.qty - 1)
            trampoline.start = max(
                int(original.start), int(original.end) - 4
            )
            trampoline.end = trampoline.start + 4
            trampoline.type = ida_hexrays.BLT_1WAY
            fallthroughs[serial] = trampoline
            created.append(trampoline)

    # copy_block() temporarily links clones into the original CFG. Scrub all
    # such links before constructing the private graph.
    created_serials = {
        int(block.serial) for block in created
    }
    for serial in range(mba.qty):
        block = mba.get_mblock(serial)
        for created_serial in created_serials:
            if block.predset.has(created_serial):
                block.predset._del(created_serial)
    for block in created:
        block.predset.clear()
        block.succset.clear()

    def mapped(serial):
        serial = int(serial)
        copied = copies.get(serial)
        return int(copied.serial) if copied is not None else serial

    for serial, original in originals.items():
        copied = copies[serial]
        successors = [int(value) for value in original.succset]
        if not successors:
            copied.type = original.type
            copied.mark_lists_dirty()
            continue
        if len(successors) == 1:
            _set_copied_single_successor(
                copied, mapped(successors[0])
            )
            continue

        branch = int(original.tail.d.b)
        fall = next(
            successor
            for successor in successors
            if successor != branch
        )
        branch_target = mapped(branch)
        trampoline = fallthroughs[serial]
        copied.type = ida_hexrays.BLT_2WAY
        copied.tail.d.make_blkref(branch_target)
        copied.succset.add_unique(trampoline.serial)
        copied.succset.add_unique(branch_target)
        trampoline.predset.add_unique(copied.serial)
        mba.get_mblock(branch_target).predset.add_unique(
            copied.serial
        )
        copied.mark_lists_dirty()
        _set_copied_single_successor(
            trampoline, mapped(fall)
        )

    root = copies[int(dispatcher.serial)]
    rewired = 0
    for predecessor in incoming:
        if _replace_single_successor(
            predecessor,
            dispatcher.serial,
            root.serial,
        ):
            rewired += 1
    if rewired != len(incoming):
        return 0, 0
    mba.mark_chains_dirty()
    return rewired, len(created)


def _localize_residual_dispatcher_root(
    mba, analysis, dispatcher
):
    """
    Compact localization fallback: copy only the dispatcher root.

    The original decision subgraph is reused exactly. Every reachable edge
    back to the old root is redirected to the copy, so the old central entry
    becomes unreachable without duplicating hundreds of comparison blocks.
    """
    reachable = _reachable_blocks(mba)
    incoming = [
        mba.get_mblock(int(serial))
        for serial in list(dispatcher.predset)
        if int(serial) in reachable
    ]
    if not incoming or any(
        block.nsucc() != 1
        or int(block.succset[0]) != dispatcher.serial
        for block in incoming
    ):
        return 0, 0
    if (
        dispatcher.nsucc() > 2
        or (
            dispatcher.nsucc() == 2
            and not _is_conditional_jump(dispatcher.tail)
        )
    ):
        return 0, 0

    successors = [
        int(value) for value in dispatcher.succset
    ]
    branch = None
    fall = None
    if len(successors) == 2:
        branch = int(dispatcher.tail.d.b)
        fall_candidates = [
            successor
            for successor in successors
            if successor != branch
        ]
        if (
            branch not in successors
            or len(fall_candidates) != 1
        ):
            return 0, 0
        fall = fall_candidates[0]

    copied = mba.copy_block(
        dispatcher, mba.qty - 1
    )
    created = [copied]
    trampoline = None
    if len(successors) == 2:
        trampoline = mba.insert_block(mba.qty - 1)
        trampoline.start = max(
            int(dispatcher.start),
            int(dispatcher.end) - 4,
        )
        trampoline.end = trampoline.start + 4
        trampoline.type = ida_hexrays.BLT_1WAY
        created.append(trampoline)

    for serial in range(mba.qty):
        block = mba.get_mblock(serial)
        for created_block in created:
            if block.predset.has(created_block.serial):
                block.predset._del(created_block.serial)
    for block in created:
        block.predset.clear()
        block.succset.clear()

    def mapped(serial):
        return (
            copied.serial
            if int(serial) == dispatcher.serial
            else int(serial)
        )

    if len(successors) == 1:
        _set_copied_single_successor(
            copied, mapped(successors[0])
        )
    elif len(successors) == 2:
        branch_target = mapped(branch)
        fall_target = mapped(fall)
        copied.type = ida_hexrays.BLT_2WAY
        copied.tail.d.make_blkref(branch_target)
        copied.succset.add_unique(trampoline.serial)
        copied.succset.add_unique(branch_target)
        trampoline.predset.add_unique(copied.serial)
        mba.get_mblock(branch_target).predset.add_unique(
            copied.serial
        )
        copied.mark_lists_dirty()
        _set_copied_single_successor(
            trampoline, fall_target
        )

    rewired = 0
    for predecessor in incoming:
        if _replace_single_successor(
            predecessor,
            dispatcher.serial,
            copied.serial,
        ):
            rewired += 1
    if rewired != len(incoming):
        return 0, 0
    mba.mark_chains_dirty()
    return rewired, len(created)


def _apply_arm_fanin_specialization(
    mba, analysis, dispatcher, deadline, max_edges=0
):
    """
    Specialize direct predecessors that enter a shared selector arm.

    Earlier state rewrites can legitimately target an arm block, adding new
    predecessors that bypass the original selector. Their selected state is
    still constant on each incoming edge and can be inlined safely.
    """
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    rewired = 0
    for dispatcher_pred in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(dispatcher_pred))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for arm_serial in list(join.predset):
            arm = mba.get_mblock(int(arm_serial))
            source = _arm_state_source(arm, state_store.l)
            if source is None or arm.nsucc() != 1:
                continue
            for source_pred_serial in list(arm.predset):
                source_pred = mba.get_mblock(
                    int(source_pred_serial)
                )
                if (
                    source_pred.nsucc() != 1
                    or int(source_pred.succset[0]) != arm.serial
                ):
                    continue
                value = ConstantResolver(
                    mba, deadline, allowed
                ).resolve_for_edge(
                    source, arm, arm.head, source_pred
                )
                if value is None:
                    continue
                target = state_targets.get(
                    int(value) & 0xFFFFFFFF
                )
                if target is None:
                    continue
                if target in (
                    join.serial,
                    arm.serial,
                    source_pred.serial,
                ):
                    continue
                if target == LOOP_TRAP_TARGET:
                    target = _create_loop_trap(
                        mba,
                        arm.start,
                        state_store,
                        value,
                    ).serial
                if (
                    arm.npred() == 1
                    and int(arm.predset[0]) == source_pred.serial
                ):
                    # A private arm can be specialized in place. Moving its
                    # body into the predecessor can duplicate prologue/frame
                    # setup or violate instruction-range invariants.
                    _copy_block_body_before_terminal(
                        arm, join, state_store
                    )
                    _insert_state_liveout(
                        arm, analysis, value
                    )
                    changed_edge = _replace_single_successor(
                        arm, join.serial, target
                    )
                elif source_pred.serial == 0:
                    # Mblock 0 has a synthetic zero-length entry range.
                    # Copying real arm/join instructions into it makes IDA
                    # 9.4 reject otherwise consistent microcode. Put the
                    # specialization in a normal cloned arm instead.
                    edge_block = mba.copy_block(
                        arm, mba.qty - 1
                    )
                    for serial in range(mba.qty):
                        block = mba.get_mblock(serial)
                        if block.predset.has(edge_block.serial):
                            block.predset._del(edge_block.serial)
                    edge_block.predset.clear()
                    edge_block.succset.clear()
                    _copy_block_body_before_terminal(
                        edge_block, join, state_store
                    )
                    _insert_state_liveout(
                        edge_block, analysis, value
                    )
                    _set_copied_single_successor(
                        edge_block, target
                    )
                    changed_edge = _replace_single_successor(
                        source_pred,
                        arm.serial,
                        edge_block.serial,
                    )
                    if changed_edge:
                        edge_block.predset.add_unique(
                            source_pred.serial
                        )
                else:
                    _copy_block_body_before_terminal(
                        source_pred, arm
                    )
                    _copy_block_body_before_terminal(
                        source_pred, join, state_store
                    )
                    _insert_state_liveout(
                        source_pred, analysis, value
                    )
                    changed_edge = _replace_single_successor(
                        source_pred, arm.serial, target
                    )
                if changed_edge:
                    rewired += 1
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(
                            mba,
                            "arm-fanin %d->%d"
                            % (source_pred.serial, target),
                        )
                    if max_edges and rewired >= max_edges:
                        mba.mark_chains_dirty()
                        return rewired
    return rewired


def _discover_arm_fanin_values(
    mba, analysis, dispatcher, deadline
):
    resolver = ConstantResolver(mba, deadline)
    values = set()
    for dispatcher_pred in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(dispatcher_pred))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for arm_serial in list(join.predset):
            arm = mba.get_mblock(int(arm_serial))
            source = _arm_state_source(arm, state_store.l)
            if source is None or arm.nsucc() != 1:
                continue
            for source_pred_serial in list(arm.predset):
                source_pred = mba.get_mblock(
                    int(source_pred_serial)
                )
                if (
                    source_pred.nsucc() != 1
                    or int(source_pred.succset[0]) != arm.serial
                ):
                    continue
                value = resolver.resolve_for_edge(
                    source, arm, arm.head, source_pred
                )
                if value is not None:
                    values.add(int(value) & 0xFFFFFFFF)
    return values


def _apply_residual_selector_specialization(
    mba, analysis, dispatcher, deadline
):
    """
    Finish a selector diamond after one arm was specialized earlier.

    The remaining shape is selector -> arm -> state-store join -> dispatcher,
    while the other selector successor already targets a real case/trap.
    """
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    rewired = 0
    for dispatcher_pred in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(dispatcher_pred))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for arm_serial in list(join.predset):
            arm = mba.get_mblock(int(arm_serial))
            if arm.nsucc() != 1 or arm.npred() != 1:
                continue
            source = _arm_state_source(arm, state_store.l)
            if source is None:
                continue
            selector = mba.get_mblock(int(arm.predset[0]))
            if (
                selector.nsucc() != 2
                or selector.tail is None
                or not _is_conditional_jump(selector.tail)
            ):
                continue
            value = ConstantResolver(
                mba, deadline, allowed
            ).resolve_for_edge(
                source,
                arm,
                arm.head,
                selector,
            )
            if value is None:
                continue
            value &= 0xFFFFFFFF
            target = state_targets.get(value)
            if target is None or target in (
                join.serial,
                arm.serial,
                selector.serial,
            ):
                continue
            if target == LOOP_TRAP_TARGET:
                target = _create_loop_trap(
                    mba,
                    arm.start,
                    state_store,
                    value,
                ).serial
            if _specialize_edge(
                arm,
                join,
                state_store,
                target,
                analysis,
                value,
            ):
                rewired += 1
    if rewired:
        mba.mark_chains_dirty()
    return rewired


def _discover_residual_selector_values(
    mba, analysis, dispatcher, deadline
):
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    values = set()
    for dispatcher_pred in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(dispatcher_pred))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for arm_serial in list(join.predset):
            arm = mba.get_mblock(int(arm_serial))
            if arm.nsucc() != 1 or arm.npred() != 1:
                continue
            source = _arm_state_source(arm, state_store.l)
            if source is None:
                continue
            selector = mba.get_mblock(int(arm.predset[0]))
            if (
                selector.nsucc() != 2
                or selector.tail is None
                or not _is_conditional_jump(selector.tail)
            ):
                continue
            value = ConstantResolver(
                mba, deadline, allowed
            ).resolve_for_edge(
                source, arm, arm.head, selector
            )
            if value is not None:
                values.add(int(value) & 0xFFFFFFFF)
    return values


def _apply_residual_join_specialization(
    mba, analysis, dispatcher, deadline
):
    """Specialize newly exposed direct joins on dispatcher-free paths."""
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    rewired = 0
    for dispatcher_pred in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(dispatcher_pred))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        resolved = []
        for pred_serial in list(join.predset):
            pred_serial = int(pred_serial)
            if pred_serial not in allowed:
                continue
            predecessor = mba.get_mblock(pred_serial)
            if (
                predecessor.nsucc() != 1
                or int(predecessor.succset[0]) != join.serial
            ):
                continue
            value = ConstantResolver(
                mba, deadline, allowed
            ).resolve_for_edge(
                state_store.l,
                join,
                state_store,
                predecessor,
            )
            if value is None:
                continue
            value &= 0xFFFFFFFF
            target = state_targets.get(value)
            if target is None or target == predecessor.serial:
                continue
            resolved.append(
                (predecessor, value, target)
            )

        if (
            resolved
            and len(resolved) == join.npred()
            and len({value for _pred, value, _target in resolved})
            == 1
            and len({target for _pred, _value, target in resolved})
            == 1
        ):
            _predecessor, value, target = resolved[0]
            if target == LOOP_TRAP_TARGET:
                target = _create_loop_trap(
                    mba,
                    state_store.ea,
                    state_store,
                    value,
                ).serial
            else:
                _insert_state_liveout(
                    join, analysis, value
                )
            join.make_nop(state_store)
            if _replace_single_successor(
                join, dispatcher.serial, target
            ):
                rewired += 1
            continue

        for predecessor, value, target in resolved:
            if target == LOOP_TRAP_TARGET:
                target = _create_loop_trap(
                    mba,
                    state_store.ea,
                    state_store,
                    value,
                ).serial
            if target == join.serial:
                changed = _redirect_self_state_edge(
                    mba,
                    predecessor,
                    join,
                    state_store,
                    analysis,
                    value,
                )
            else:
                changed = _specialize_edge(
                    predecessor,
                    join,
                    state_store,
                    target,
                    analysis,
                    value,
                )
            if changed:
                rewired += 1
    if rewired:
        mba.mark_chains_dirty()
    return rewired


def _discover_residual_join_values(
    mba, analysis, dispatcher, deadline
):
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    values = set()
    for dispatcher_pred in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(dispatcher_pred))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for pred_serial in list(join.predset):
            pred_serial = int(pred_serial)
            if pred_serial not in allowed:
                continue
            predecessor = mba.get_mblock(pred_serial)
            if (
                predecessor.nsucc() != 1
                or int(predecessor.succset[0]) != join.serial
            ):
                continue
            value = ConstantResolver(
                mba, deadline, allowed
            ).resolve_for_edge(
                state_store.l,
                join,
                state_store,
                predecessor,
            )
            if value is not None:
                values.add(int(value) & 0xFFFFFFFF)
    return values


def _apply_bridge_fanin_specialization(
    mba, analysis, dispatcher, deadline
):
    """Split a shared side-effect bridge by its incoming state value."""
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    rewired = 0
    for dispatcher_pred in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(dispatcher_pred))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for bridge_serial in list(join.predset):
            bridge = mba.get_mblock(int(bridge_serial))
            if (
                bridge.nsucc() != 1
                or int(bridge.succset[0]) != join.serial
                or bridge.npred() < 2
            ):
                continue
            for source_serial in list(bridge.predset):
                source_serial = int(source_serial)
                if source_serial not in allowed:
                    continue
                source = mba.get_mblock(source_serial)
                if (
                    source.nsucc() != 1
                    or int(source.succset[0])
                    != bridge.serial
                ):
                    continue
                value = ConstantResolver(
                    mba,
                    deadline,
                    allowed,
                    {bridge.serial: source.serial},
                ).resolve_for_edge(
                    state_store.l,
                    join,
                    state_store,
                    bridge,
                )
                if value is None:
                    continue
                value &= 0xFFFFFFFF
                target = state_targets.get(value)
                if target is None or target in (
                    source.serial,
                    bridge.serial,
                    join.serial,
                ):
                    continue
                if target == LOOP_TRAP_TARGET:
                    target = _create_loop_trap(
                        mba,
                        state_store.ea,
                        state_store,
                        value,
                    ).serial
                _copy_block_body_before_terminal(
                    source, bridge
                )
                _copy_block_body_before_terminal(
                    source, join, state_store
                )
                _insert_state_liveout(
                    source, analysis, value
                )
                if _replace_single_successor(
                    source, bridge.serial, target
                ):
                    rewired += 1
    if rewired:
        mba.mark_chains_dirty()
    return rewired


def _discover_bridge_fanin_values(
    mba, analysis, dispatcher, deadline
):
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    values = set()
    for dispatcher_pred in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        join = mba.get_mblock(int(dispatcher_pred))
        stores = [
            insn
            for insn in _iter_insns(join)
            if _is_state_store(insn, analysis.state_mcode_key)
        ]
        if len(stores) != 1:
            continue
        state_store = stores[0]
        for bridge_serial in list(join.predset):
            bridge = mba.get_mblock(int(bridge_serial))
            if (
                bridge.nsucc() != 1
                or int(bridge.succset[0]) != join.serial
                or bridge.npred() < 2
            ):
                continue
            for source_serial in list(bridge.predset):
                source_serial = int(source_serial)
                if source_serial not in allowed:
                    continue
                source = mba.get_mblock(source_serial)
                value = ConstantResolver(
                    mba,
                    deadline,
                    allowed,
                    {bridge.serial: source.serial},
                ).resolve_for_edge(
                    state_store.l,
                    join,
                    state_store,
                    bridge,
                )
                if value is not None:
                    values.add(
                        int(value) & 0xFFFFFFFF
                    )
    return values


def _post_store_bridge_shapes(
    mba, analysis, dispatcher, deadline
):
    """
    Yield STATE_STORE -> side-effect bridge -> dispatcher chains.

    Hex-Rays often splits a source-level case tail into two microblocks: the
    first writes the flattened state and the second materializes unrelated
    constants before jumping to the dispatcher.  The ordinary join pass only
    recognizes a state store in a direct dispatcher predecessor.
    """
    allowed = _reachable_blocks(mba, {dispatcher.serial})
    for bridge_serial in list(dispatcher.predset):
        if time.monotonic() > deadline:
            break
        bridge_serial = int(bridge_serial)
        bridge = mba.get_mblock(bridge_serial)
        if (
            bridge_serial not in allowed
            or bridge.nsucc() != 1
            or int(bridge.succset[0]) != dispatcher.serial
            or any(
                _is_state_store(
                    insn, analysis.state_mcode_key
                )
                for insn in _iter_insns(bridge)
            )
        ):
            continue
        for store_serial in list(bridge.predset):
            store_serial = int(store_serial)
            if store_serial not in allowed:
                continue
            store_block = mba.get_mblock(store_serial)
            if (
                store_block.nsucc() != 1
                or int(store_block.succset[0])
                != bridge.serial
            ):
                continue
            stores = [
                insn
                for insn in _iter_insns(store_block)
                if _is_state_store(
                    insn, analysis.state_mcode_key
                )
            ]
            if len(stores) == 1:
                yield store_block, stores[0], bridge, allowed


def _discover_post_store_bridge_values(
    mba, analysis, dispatcher, deadline
):
    values = set()
    for store_block, state_store, _bridge, allowed in (
        _post_store_bridge_shapes(
            mba, analysis, dispatcher, deadline
        )
    ):
        incoming = [
            mba.get_mblock(int(serial))
            for serial in list(store_block.predset)
            if int(serial) in allowed
        ]
        if not incoming:
            value = ConstantResolver(
                mba, deadline, allowed
            ).resolve_for_edge(
                state_store.l,
                store_block,
                state_store,
                None,
            )
            if value is not None:
                values.add(int(value) & 0xFFFFFFFF)
            continue
        resolver = ConstantResolver(mba, deadline, allowed)
        for predecessor in incoming:
            if (
                predecessor.nsucc() != 1
                or int(predecessor.succset[0])
                != store_block.serial
            ):
                continue
            value = resolver.resolve_for_edge(
                state_store.l,
                store_block,
                state_store,
                predecessor,
            )
            if value is not None:
                values.add(int(value) & 0xFFFFFFFF)
    return values


def _apply_post_store_bridge_specialization(
    mba, analysis, dispatcher, deadline
):
    """
    Bypass STATE_STORE -> side-effect bridge -> dispatcher chains.

    The bridge body is copied onto each specialized path, so only the
    flattening state transition disappears.  A chain with one state value is
    rewritten in place; a mixed fan-in is specialized per incoming edge.
    """
    state_targets = _microcode_state_targets(
        mba, analysis, dispatcher
    )
    rewired = 0
    for store_block, state_store, bridge, allowed in list(
        _post_store_bridge_shapes(
            mba, analysis, dispatcher, deadline
        )
    ):
        if time.monotonic() > deadline:
            break
        incoming = [
            mba.get_mblock(int(serial))
            for serial in list(store_block.predset)
            if int(serial) in allowed
        ]
        resolver = ConstantResolver(mba, deadline, allowed)
        resolved = []
        for predecessor in incoming:
            if (
                predecessor.nsucc() != 1
                or int(predecessor.succset[0])
                != store_block.serial
            ):
                continue
            value = resolver.resolve_for_edge(
                state_store.l,
                store_block,
                state_store,
                predecessor,
            )
            if value is None:
                continue
            value = int(value) & 0xFFFFFFFF
            target = state_targets.get(value)
            if target is None or target in (
                bridge.serial,
                dispatcher.serial,
            ):
                continue
            resolved.append((predecessor, value, target))

        if (
            resolved
            and len(resolved) == len(incoming)
            and len(
                {value for _pred, value, _target in resolved}
            )
            == 1
            and len(
                {target for _pred, _value, target in resolved}
            )
            == 1
        ):
            _predecessor, value, target = resolved[0]
            if target == LOOP_TRAP_TARGET:
                target = _create_loop_trap(
                    mba,
                    state_store.ea,
                    state_store,
                    value,
                ).serial
            _copy_block_body_before_terminal(
                store_block, bridge
            )
            store_block.make_nop(state_store)
            _insert_state_liveout(
                store_block, analysis, value
            )
            if _replace_single_successor(
                store_block, bridge.serial, target
            ):
                rewired += 1
            continue

        for predecessor, value, target in resolved:
            # Block zero contains the function prologue and must not absorb
            # duplicated case bodies.  Its entry transition is handled by
            # the dedicated initial-state pass.
            if predecessor.serial == 0:
                continue
            if target == LOOP_TRAP_TARGET:
                target = _create_loop_trap(
                    mba,
                    state_store.ea,
                    state_store,
                    value,
                ).serial
            if target in (
                predecessor.serial,
                bridge.serial,
                dispatcher.serial,
            ):
                continue
            _copy_block_body_before_terminal(
                predecessor, store_block, state_store
            )
            _copy_block_body_before_terminal(
                predecessor, bridge
            )
            _insert_state_liveout(
                predecessor, analysis, value
            )
            if _replace_single_successor(
                predecessor, store_block.serial, target
            ):
                rewired += 1
    if rewired:
        mba.mark_chains_dirty()
    return rewired


class DPCFFEngine:
    def __init__(self):
        self.analysis_cache = {}
        self.results = {}
        self.full_ready = set()
        self.in_progress = set()

    def clear_cache(self):
        self.analysis_cache.clear()
        self.results.clear()
        self.full_ready.clear()

    def _analysis(self, function_ea):
        cached = self.analysis_cache.get(function_ea)
        if isinstance(cached, Exception):
            raise cached
        if cached is not None:
            return cached
        try:
            result = dp_cff_core.load_analysis_report(function_ea)
            if result is None:
                if not AUTO_ANALYZE_IN_HOOK:
                    raise RuntimeError(
                        "function is not prepared; run dp_cff_prepare() first"
                    )
                result = dp_cff_core.analyze_function(function_ea)
            dp_cff_core.populate_initial_state(result)
        except Exception as exc:
            self.analysis_cache[function_ea] = exc
            raise
        self.analysis_cache[function_ea] = result
        return result

    def process(self, mba, audit_only=None, force_full=False):
        global REWRITE_LOOP_TRAPS, REWRITE_SHARED_SELECTORS

        started = time.monotonic()
        function = mba.get_curfunc()
        function_ea = int(function.start_ea)
        result = FunctionResult(
            function_ea=function_ea,
            function_name=ida_funcs.get_func_name(function_ea),
            mcode_blocks=int(mba.qty),
            audit_only=AUDIT_ONLY if audit_only is None else bool(audit_only),
        )
        if function_ea in self.in_progress:
            return result
        if mba.qty < MIN_MCODE_BLOCKS:
            return result

        # Cheap prefilter before assembly-level state discovery.
        max_indegree = 0
        for serial in range(mba.qty):
            max_indegree = max(max_indegree, mba.get_mblock(serial).npred())
        if max_indegree < MIN_MCODE_DISPATCH_PREDS:
            return result

        deadline = started + MAX_FUNCTION_SECONDS
        self.in_progress.add(function_ea)
        saved_loop_mode = REWRITE_LOOP_TRAPS
        saved_selector_mode = REWRITE_SHARED_SELECTORS
        full_allowed = (
            bool(force_full)
            or not FULL_READY_ONLY
            or function_ea in self.full_ready
        )
        if not full_allowed:
            REWRITE_LOOP_TRAPS = False
            REWRITE_SHARED_SELECTORS = False
        result.full_mode = bool(
            full_allowed
            and (saved_loop_mode or saved_selector_mode)
        )
        try:
            analysis = self._analysis(function_ea)
            result.state_slot = analysis.state_key
            result.dispatcher_ea = analysis.dispatcher_ea
            result.states = len(analysis.states)
            result.mapped_states = analysis.resolved_count

            initial_state = analysis.initial_state
            initial_resolved = (
                initial_state is not None
                and (
                    initial_state in analysis.state_to_ea
                    or initial_state in analysis.state_loop_ea
                    or initial_state in analysis.state_exit_ea
                )
            )
            if not initial_resolved:
                # Removing the dispatcher without a proven entry edge can
                # collapse a live protected function into a fake infinite
                # loop. Keep conservative rewrites available, but never run
                # loop/selector cleanup for such an analysis.
                REWRITE_LOOP_TRAPS = False
                REWRITE_SHARED_SELECTORS = False
                result.full_mode = False
                if force_full:
                    raise RuntimeError(
                        "initial dispatcher state is not proven"
                    )

            dispatcher = _find_dispatcher_block(
                mba, analysis.dispatcher_ea
            )
            if dispatcher is None:
                raise RuntimeError("dispatcher has no matching microblock")
            if dispatcher.npred() < MIN_MCODE_DISPATCH_PREDS:
                raise RuntimeError("microcode dispatcher indegree is too low")
            result.dispatcher_serial = dispatcher.serial

            plans = _collect_join_plans(
                mba, analysis, dispatcher, deadline
            )
            selector_plans = []
            if REWRITE_SHARED_SELECTORS:
                selector_plans = _collect_shared_selector_plans(
                    mba,
                    analysis,
                    dispatcher,
                    time.monotonic() + MAX_FUNCTION_SECONDS,
                )
                unresolved_joins = {
                    plan.join_serial
                    for plan in plans
                    if plan.unresolved_edges
                }
                selector_plans = [
                    plan
                    for plan in selector_plans
                    if plan["join"] in unresolved_joins
                ]
            result.joins = len(plans)
            result.resolved_edges = sum(
                len(plan.edge_targets) for plan in plans
            )
            result.unresolved_edges = sum(
                len(plan.unresolved_edges) for plan in plans
            )
            result.selector_sources = sum(
                len(source_serials)
                for selector_plan in selector_plans
                for source_serials in selector_plan["groups"].values()
            )

            if result.audit_only:
                return result

            # Snapshot finite state sets on the still-pristine graph so the
            # residual finite-selector pass can convert joins that later
            # rewriting makes unresolvable. Keyed by stable state-store EA.
            # Gated to the confirmed-safe allowlist so an unvalidated transform
            # cannot regress a function's real F5 (see RESIDUAL_FINSEL_ALLOW).
            residual_finsel_enabled = (
                RESIDUAL_FINSEL_ALLOW is None
                or function_ea in RESIDUAL_FINSEL_ALLOW
            )
            residual_value_sets = {}
            if residual_finsel_enabled:
                residual_value_sets = _snapshot_residual_value_sets(
                    mba,
                    analysis,
                    dispatcher,
                    time.monotonic() + MAX_FUNCTION_SECONDS,
                    only_joins={
                        plan.join_serial
                        for plan in plans
                        if plan.unresolved_edges
                    },
                )

            expansions = 0
            changed = False
            mutation_deadline = (
                time.monotonic() + MAX_FUNCTION_SECONDS
            )
            initial_edges = _rewrite_initial_dispatcher_edge(
                mba, analysis, dispatcher
            )
            if initial_edges:
                result.initial_edges += initial_edges
                changed = True
            for plan in plans:
                if time.monotonic() > mutation_deadline:
                    break
                join = mba.get_mblock(plan.join_serial)
                state_store = next(
                    (
                        insn
                        for insn in _iter_insns(join)
                        if _is_state_store(
                            insn, analysis.state_mcode_key
                        )
                    ),
                    None,
                )
                if state_store is None or not plan.edge_targets:
                    continue

                loop_trap = None
                if LOOP_TRAP_TARGET in plan.edge_targets.values():
                    # A shared high-indegree trap makes Hex-Rays structuring
                    # explode on large functions. One local trap per join
                    # keeps every infinite branch reducible.
                    loop_state = next(
                        plan.edge_values[predecessor]
                        for predecessor, target
                        in plan.edge_targets.items()
                        if target == LOOP_TRAP_TARGET
                        and predecessor in plan.edge_values
                    )
                    loop_trap = _create_loop_trap(
                        mba,
                        state_store.ea,
                        state_store,
                        loop_state,
                    )
                    result.loop_traps += 1
                effective_targets = {
                    predecessor: (
                        loop_trap.serial
                        if target == LOOP_TRAP_TARGET
                        else target
                    )
                    for predecessor, target in plan.edge_targets.items()
                }
                all_targets = set(effective_targets.values())
                resolved_states = {
                    plan.edge_values[predecessor]
                    for predecessor in effective_targets
                    if predecessor in plan.edge_values
                }
                all_incoming_resolved = (
                    len(plan.original_preds) > 0
                    and len(plan.edge_targets)
                    == len(plan.original_preds)
                )
                if (
                    all_incoming_resolved
                    and len(all_targets) == 1
                    and len(resolved_states) == 1
                ):
                    target = next(iter(all_targets))
                    state = next(iter(resolved_states))
                    join.make_nop(state_store)
                    if (
                        loop_trap is None
                        or target != loop_trap.serial
                    ):
                        _insert_state_liveout(
                            join, analysis, state
                        )
                    if _replace_single_successor(
                        join, dispatcher.serial, target
                    ):
                        result.direct_rewrites += 1
                        changed = True
                    continue

                body = _join_body(join, state_store)
                if (
                    join.npred() > MAX_JOIN_PREDS
                    or len(body) > MAX_JOIN_INSNS
                ):
                    result.skipped_joins += 1
                    continue

                for pred_serial, target in list(
                    effective_targets.items()
                ):
                    if expansions >= MAX_EDGE_EXPANSIONS:
                        break
                    predecessor = mba.get_mblock(pred_serial)
                    state = plan.edge_values.get(pred_serial)
                    if target == join.serial:
                        edge_changed = _redirect_self_state_edge(
                            mba,
                            predecessor,
                            join,
                            state_store,
                            analysis,
                            state,
                        )
                        if edge_changed:
                            result.side_effect_loops += 1
                    else:
                        edge_changed = _specialize_edge(
                            predecessor,
                            join,
                            state_store,
                            target,
                            analysis,
                            state,
                        )
                    if edge_changed:
                        expansions += 1
                        result.specialized_edges += 1
                        changed = True

            # Shared selector cloning is substantially more expensive than
            # ordinary join rewrites on very large functions. Run it second
            # so a bounded callback always makes the highest-value progress
            # before its time budget is exhausted.
            for selector_plan in selector_plans:
                if (
                    time.monotonic() > mutation_deadline
                    or result.selector_clones
                    >= MAX_SELECTOR_CLONES
                ):
                    break
                join = mba.get_mblock(selector_plan["join"])
                selector = mba.get_mblock(
                    selector_plan["selector"]
                )
                fall_arm = mba.get_mblock(
                    selector_plan["fall_arm"]
                )
                branch_arm = mba.get_mblock(
                    selector_plan["branch_arm"]
                )
                bridge = (
                    mba.get_mblock(selector_plan["bridge"])
                    if selector_plan["bridge"] is not None
                    else None
                )
                state_store = next(
                    (
                        insn
                        for insn in _iter_insns(join)
                        if _is_state_store(
                            insn, analysis.state_mcode_key
                        )
                    ),
                    None,
                )
                if state_store is None:
                    continue
                for targets, source_serials in selector_plan[
                    "groups"
                ].items():
                    if (
                        result.selector_clones
                        >= MAX_SELECTOR_CLONES
                    ):
                        break
                    (
                        fall_target,
                        branch_target,
                        fall_state,
                        branch_state,
                    ) = targets
                    private_group = (
                        len(selector_plan["groups"]) == 1
                        and set(source_serials)
                        == {
                            int(serial)
                            for serial in selector.predset
                        }
                    )
                    if private_group:
                        rewired = (
                            _specialize_private_selector_group(
                                mba,
                                analysis,
                                fall_arm,
                                branch_arm,
                                bridge,
                                join,
                                state_store,
                                fall_target,
                                branch_target,
                                fall_state,
                                branch_state,
                            )
                        )
                    else:
                        rewired = _clone_selector_group(
                            mba,
                            analysis,
                            selector,
                            fall_arm,
                            branch_arm,
                            bridge,
                            join,
                            state_store,
                            source_serials,
                            fall_target,
                            branch_target,
                            fall_state,
                            branch_state,
                        )
                    if rewired:
                        result.selector_clones += 1
                        changed = True
                        if (
                            VERIFY_AFTER_REWRITE
                            and DEBUG_VERIFY_STAGES
                        ):
                            _verify_mba(
                                mba,
                                "selector-clone %d sources=%s"
                                % (
                                    selector.serial,
                                    ",".join(
                                        str(value)
                                        for value in source_serials
                                    ),
                                ),
                            )

            if REWRITE_SHARED_SELECTORS:
                for _round in range(3):
                    fanin = _apply_arm_fanin_specialization(
                        mba,
                        analysis,
                        dispatcher,
                        time.monotonic()
                        + MAX_FUNCTION_SECONDS,
                    )
                    if not fanin:
                        break
                    result.arm_fanin_edges += fanin
                    changed = True
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(mba, "post-arm-fanin")
                for _round in range(3):
                    residual = (
                        _apply_residual_selector_specialization(
                            mba,
                            analysis,
                            dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                    )
                    if not residual:
                        break
                    result.residual_selector_edges += residual
                    changed = True
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(
                            mba, "post-residual-selector"
                        )
                for _round in range(6):
                    residual_join = (
                        _apply_residual_join_specialization(
                            mba,
                            analysis,
                            dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                    )
                    if not residual_join:
                        break
                    result.residual_join_edges += residual_join
                    changed = True
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(
                            mba, "post-residual-join"
                        )

                # Newly specialized joins can expose another selector, and a
                # selector can expose another direct join. Alternate all
                # residual passes to a bounded fixed point.
                for _round in range(8):
                    progress = 0
                    fanin = _apply_arm_fanin_specialization(
                        mba,
                        analysis,
                        dispatcher,
                        time.monotonic()
                        + MAX_FUNCTION_SECONDS,
                    )
                    result.arm_fanin_edges += fanin
                    progress += fanin
                    residual = (
                        _apply_residual_selector_specialization(
                            mba,
                            analysis,
                            dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                    )
                    result.residual_selector_edges += residual
                    progress += residual
                    residual_join = (
                        _apply_residual_join_specialization(
                            mba,
                            analysis,
                            dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                    )
                    result.residual_join_edges += residual_join
                    progress += residual_join
                    bridge_fanin = (
                        _apply_bridge_fanin_specialization(
                            mba,
                            analysis,
                            dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                    )
                    result.bridge_fanin_edges += bridge_fanin
                    progress += bridge_fanin
                    post_store_bridge = (
                        _apply_post_store_bridge_specialization(
                            mba,
                            analysis,
                            dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                    )
                    result.bridge_fanin_edges += (
                        post_store_bridge
                    )
                    progress += post_store_bridge
                    if not progress:
                        break
                    changed = True
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(mba, "post-fixed-point")

                for _round in range(4):
                    recursive_fanin = (
                        _apply_recursive_fanin_specialization(
                            mba,
                            analysis,
                            dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                    )
                    if not recursive_fanin:
                        break
                    result.recursive_fanin_edges += (
                        recursive_fanin
                    )
                    changed = True
                    residual_join = (
                        _apply_residual_join_specialization(
                            mba,
                            analysis,
                            dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                    )
                    result.residual_join_edges += (
                        residual_join
                    )
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(
                            mba, "post-recursive-fanin"
                        )

                (
                    finite_selector_edges,
                    finite_selector_blocks,
                ) = _apply_finite_state_selector_specialization(
                    mba,
                    analysis,
                    dispatcher,
                    time.monotonic()
                    + MAX_FUNCTION_SECONDS,
                    allow_synth=residual_finsel_enabled,
                )
                if finite_selector_edges:
                    result.finite_selector_edges += (
                        finite_selector_edges
                    )
                    result.finite_selector_blocks += (
                        finite_selector_blocks
                    )
                    changed = True
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(
                            mba, "post-finite-selector"
                        )

                (
                    residual_finsel_edges,
                    residual_finsel_blocks,
                ) = _apply_residual_finite_selector(
                    mba,
                    analysis,
                    dispatcher,
                    time.monotonic() + MAX_FUNCTION_SECONDS,
                    residual_value_sets,
                )
                if residual_finsel_edges:
                    result.finite_selector_edges += (
                        residual_finsel_edges
                    )
                    result.finite_selector_blocks += (
                        residual_finsel_blocks
                    )
                    changed = True
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(
                            mba, "post-residual-finite-selector"
                        )

                if (
                    LOCALIZE_RESIDUAL_DISPATCHER
                    and dispatcher.serial
                    in _reachable_blocks(mba)
                ):
                    (
                        localized_edges,
                        localized_blocks,
                    ) = _localize_residual_dispatcher_root(
                        mba, analysis, dispatcher
                    )
                    if localized_edges:
                        result.localized_dispatcher_edges += (
                            localized_edges
                        )
                        result.localized_dispatcher_blocks += (
                            localized_blocks
                        )
                        changed = True
                        if (
                            VERIFY_AFTER_REWRITE
                            and DEBUG_VERIFY_STAGES
                        ):
                            _verify_mba(
                                mba,
                                "post-localized-dispatcher",
                            )

            if changed:
                mba.mark_chains_dirty()
                if VERIFY_AFTER_REWRITE and DEBUG_VERIFY_STAGES:
                    _verify_mba(mba, "post-rewrite")
            reachable = _reachable_blocks(mba)
            result.dispatcher_reachable = (
                dispatcher.serial in reachable
            )
            if not result.dispatcher_reachable:
                if (mba.qty - 1) in reachable:
                    mba.remove_empty_and_unreachable_blocks()
                    if (
                        VERIFY_AFTER_REWRITE
                        and DEBUG_VERIFY_STAGES
                    ):
                        _verify_mba(mba, "post-remove")
                    # Do not call mba.merge_blocks() here. On IDA 9.4 it
                    # can corrupt otherwise valid LOCOPT microcode after
                    # a large unreachable-block purge.
                    mba.mark_chains_dirty()
                    result.cleanup_applied = True
                else:
                    # Cleaning a purely non-returning CFG orphans BLT_STOP
                    # in IDA 9.4. The next Hex-Rays maturity can remove the
                    # already unreachable dispatcher safely.
                    result.cleanup_deferred = True
            if VERIFY_AFTER_REWRITE:
                _verify_mba(mba, "final")
            return result
        except Exception as exc:
            result.error = "%s: %s" % (
                exc.__class__.__name__,
                str(exc),
            )
            if VERBOSE:
                _log(
                    "0x%X failed: %s" % (function_ea, result.error)
                )
                traceback.print_exc()
            return result
        finally:
            REWRITE_LOOP_TRAPS = saved_loop_mode
            REWRITE_SHARED_SELECTORS = saved_selector_mode
            result.elapsed_ms = int(
                (time.monotonic() - started) * 1000
            )
            self.results[function_ea] = result
            self.in_progress.discard(function_ea)
            if VERBOSE and (
                result.state_slot
                or result.error
                or result.resolved_edges
            ):
                _log(
                    "0x%X %s: states=%d/%d joins=%d edges=%d "
                    "direct=%d specialized=%d selectors=%d/%d fanin=%d "
                    "residual=%d/%d bridge=%d recursive=%d "
                    "finite=%d/%d "
                    "localized=%d/%d initial=%d "
                    "sidefx_loops=%d traps=%d unresolved=%d "
                    "skipped=%d time=%dms%s"
                    % (
                        function_ea,
                        result.function_name,
                        result.mapped_states,
                        result.states,
                        result.joins,
                        result.resolved_edges,
                        result.direct_rewrites,
                        result.specialized_edges,
                        result.selector_clones,
                        result.selector_sources,
                        result.arm_fanin_edges,
                        result.residual_selector_edges,
                        result.residual_join_edges,
                        result.bridge_fanin_edges,
                        result.recursive_fanin_edges,
                        result.finite_selector_edges,
                        result.finite_selector_blocks,
                        result.localized_dispatcher_edges,
                        result.localized_dispatcher_blocks,
                        result.initial_edges,
                        result.side_effect_loops,
                        result.loop_traps,
                        result.unresolved_edges,
                        result.skipped_joins,
                        result.elapsed_ms,
                        " [audit]" if result.audit_only else "",
                    )
                )

    def export_results(self, path):
        payload = [
            asdict(self.results[key]) for key in sorted(self.results)
        ]
        Path(path).write_text(
            json.dumps(payload, indent=2), encoding="utf-8"
        )
        return path


ENGINE = DPCFFEngine()


class DPCFFHooks(ida_hexrays.Hexrays_Hooks):
    def mba_maturity(self, mba, reqmat):
        if DEBUG_MATURITY:
            _log(
                "maturity 0x%X: req=%s current=%s blocks=%d"
                % (mba.entry_ea, reqmat, mba.maturity, mba.qty)
            )
        # reqmat is the caller's final requested maturity (usually GLBOPT3),
        # while mba.maturity is the stage that has just been reached.
        if not ENABLED or mba.maturity != ida_hexrays.MMAT_LOCOPT:
            return 0
        ENGINE.process(mba)
        return 0


HOOKS = None


def dp_cff_install():
    global HOOKS
    if HOOKS is not None:
        return HOOKS
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays decompiler is unavailable")
    HOOKS = DPCFFHooks()
    if not HOOKS.hook():
        HOOKS = None
        raise RuntimeError("failed to install Hex-Rays hooks")
    _log(
        "installed (%s)"
        % ("audit-only" if AUDIT_ONLY else "CFG rewrite enabled")
    )
    cache_path = dp_cff_default_cache_path()
    if cache_path.exists():
        try:
            count = dp_cff_load_cache(cache_path)
            _log("loaded %d prepared functions from %s" % (count, cache_path))
        except Exception as exc:
            _log("cache load failed: %s" % exc)
    return HOOKS


def dp_cff_uninstall():
    global HOOKS
    if HOOKS is not None:
        HOOKS.unhook()
        HOOKS = None
        _log("uninstalled")


def dp_cff_config(
    enabled=None,
    audit_only=None,
    verbose=None,
    verify=None,
    auto_analyze_in_hook=None,
    rewrite_loop_traps=None,
    rewrite_shared_selectors=None,
    localize_residual_dispatcher=None,
    full_ready_only=None,
):
    global ENABLED, AUDIT_ONLY, VERBOSE, VERIFY_AFTER_REWRITE
    global AUTO_ANALYZE_IN_HOOK
    global REWRITE_LOOP_TRAPS
    global REWRITE_SHARED_SELECTORS
    global LOCALIZE_RESIDUAL_DISPATCHER
    global FULL_READY_ONLY
    if enabled is not None:
        ENABLED = bool(enabled)
    if audit_only is not None:
        AUDIT_ONLY = bool(audit_only)
    if verbose is not None:
        VERBOSE = bool(verbose)
    if verify is not None:
        VERIFY_AFTER_REWRITE = bool(verify)
    if auto_analyze_in_hook is not None:
        AUTO_ANALYZE_IN_HOOK = bool(auto_analyze_in_hook)
    if rewrite_loop_traps is not None:
        REWRITE_LOOP_TRAPS = bool(rewrite_loop_traps)
    if rewrite_shared_selectors is not None:
        REWRITE_SHARED_SELECTORS = bool(
            rewrite_shared_selectors
        )
    if localize_residual_dispatcher is not None:
        LOCALIZE_RESIDUAL_DISPATCHER = bool(
            localize_residual_dispatcher
        )
    if full_ready_only is not None:
        FULL_READY_ONLY = bool(full_ready_only)
    return {
        "enabled": ENABLED,
        "audit_only": AUDIT_ONLY,
        "verbose": VERBOSE,
        "verify": VERIFY_AFTER_REWRITE,
        "auto_analyze_in_hook": AUTO_ANALYZE_IN_HOOK,
        "rewrite_loop_traps": REWRITE_LOOP_TRAPS,
        "rewrite_shared_selectors": REWRITE_SHARED_SELECTORS,
        "localize_residual_dispatcher": (
            LOCALIZE_RESIDUAL_DISPATCHER
        ),
        "full_ready_only": FULL_READY_ONLY,
        "full_ready_functions": len(ENGINE.full_ready),
    }


def _generate_locopt_mba(func):
    failure = ida_hexrays.hexrays_failure_t()
    ranges = ida_hexrays.mba_ranges_t(func)
    mba = ida_hexrays.gen_microcode(
        ranges,
        failure,
        None,
        ida_hexrays.DECOMP_NO_CACHE,
        ida_hexrays.MMAT_LOCOPT,
    )
    if mba is None:
        raise RuntimeError(
            "microcode generation failed at 0x%X: %s"
            % (failure.errea, failure.desc())
        )
    return mba


def dp_cff_prepare(ea=None, enrich=True, deep=False):
    """
    Perform the expensive assembly discovery outside the Hex-Rays callback.

    The result is cached in memory. Existing .cff_<EA>.json reports are loaded
    immediately, so the two main ios_runtime functions need no rescan.
    """
    global ENABLED, REWRITE_LOOP_TRAPS, REWRITE_SHARED_SELECTORS
    global LOCALIZE_RESIDUAL_DISPATCHER
    global VERIFY_AFTER_REWRITE, VERBOSE

    if ea is None:
        ea = ida_kernwin.get_screen_ea()
    func = ida_funcs.get_func(ea)
    if not func:
        raise RuntimeError("place the cursor inside a function")
    started = time.monotonic()
    analysis = dp_cff_core.load_analysis_report(func.start_ea)
    source = "report"
    if analysis is None:
        source = "assembly scan"
        analysis = dp_cff_core.analyze_function(func.start_ea)
    dp_cff_core.populate_state_entry_regs(analysis)
    dp_cff_core.populate_initial_state(analysis)
    ENGINE.analysis_cache[func.start_ea] = analysis

    enrichment = {"tested": 0, "resolved": 0}
    selector_enrichment = {"tested": 0, "resolved": 0}
    selector_shapes = 0
    selector_values = 0
    retried = {"tested": 0, "resolved": 0}
    discovered_values = 0
    loop_states = 0
    deep_rounds = 0
    deep_tested = 0
    deep_resolved = 0
    if enrich:
        was_enabled = ENABLED
        ENABLED = False
        try:
            mba = _generate_locopt_mba(func)
            dispatcher = _find_dispatcher_block(
                mba, analysis.dispatcher_ea
            )
            if dispatcher is None:
                raise RuntimeError(
                    "dispatcher has no matching microblock"
                )
            _calibrate_state_mcode_key(
                mba, analysis, dispatcher
            )
            plans = _collect_join_plans(
                mba,
                analysis,
                dispatcher,
                time.monotonic() + MAX_FUNCTION_SECONDS,
            )
            values = {
                value
                for plan in plans
                for value in plan.edge_values.values()
            }
            values.update(
                _discover_post_store_bridge_values(
                    mba,
                    analysis,
                    dispatcher,
                    time.monotonic()
                    + MAX_FUNCTION_SECONDS,
                )
            )
            discovered_values = len(values)
            enrichment = dp_cff_core.resolve_additional_states(
                analysis, values
            )
            selector_discovery = _discover_shared_selector_values(
                mba,
                analysis,
                dispatcher,
                time.monotonic() + MAX_FUNCTION_SECONDS,
            )
            selector_shapes = selector_discovery["shapes"]
            selector_values = len(selector_discovery["values"])
            selector_enrichment = dp_cff_core.resolve_additional_states(
                analysis, selector_discovery["values"]
            )
            retried = dp_cff_core.retry_unresolved_states(analysis)
            loop_states = dp_cff_core.resolve_loop_states(analysis)

            if deep:
                saved_loop_mode = REWRITE_LOOP_TRAPS
                saved_selector_mode = REWRITE_SHARED_SELECTORS
                saved_localize_mode = (
                    LOCALIZE_RESIDUAL_DISPATCHER
                )
                saved_verify = VERIFY_AFTER_REWRITE
                saved_verbose = VERBOSE
                REWRITE_LOOP_TRAPS = True
                REWRITE_SHARED_SELECTORS = True
                LOCALIZE_RESIDUAL_DISPATCHER = False
                VERIFY_AFTER_REWRITE = False
                VERBOSE = False
                try:
                    for _round in range(6):
                        deep_mba = _generate_locopt_mba(func)
                        deep_dispatcher = _find_dispatcher_block(
                            deep_mba, analysis.dispatcher_ea
                        )
                        if deep_dispatcher is None:
                            break
                        deep_result = ENGINE.process(
                            deep_mba,
                            audit_only=False,
                            force_full=True,
                        )
                        if (
                            deep_result.error
                            or not deep_result.dispatcher_reachable
                        ):
                            break
                        if (
                            deep_result.dispatcher_serial < 0
                            or deep_result.dispatcher_serial
                            >= deep_mba.qty
                        ):
                            break
                        deep_dispatcher = deep_mba.get_mblock(
                            deep_result.dispatcher_serial
                        )
                        deep_values = _discover_arm_fanin_values(
                            deep_mba,
                            analysis,
                            deep_dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                        # Rewriting one dispatcher edge can expose a second
                        # state-store join that was not an original dispatcher
                        # predecessor. Feed every newly constant join value
                        # back through the assembly dispatcher, not just the
                        # shared-selector arm fan-in values.
                        deep_plans = _collect_join_plans(
                            deep_mba,
                            analysis,
                            deep_dispatcher,
                            time.monotonic()
                            + MAX_FUNCTION_SECONDS,
                        )
                        deep_values.update(
                            value
                            for plan in deep_plans
                            for value in plan.edge_values.values()
                        )
                        deep_values.update(
                            _discover_residual_selector_values(
                                deep_mba,
                                analysis,
                                deep_dispatcher,
                                time.monotonic()
                                + MAX_FUNCTION_SECONDS,
                            )
                        )
                        deep_values.update(
                            _discover_residual_join_values(
                                deep_mba,
                                analysis,
                                deep_dispatcher,
                                time.monotonic()
                                + MAX_FUNCTION_SECONDS,
                            )
                        )
                        deep_values.update(
                            _discover_bridge_fanin_values(
                                deep_mba,
                                analysis,
                                deep_dispatcher,
                                time.monotonic()
                                + MAX_FUNCTION_SECONDS,
                            )
                        )
                        deep_values.update(
                            _discover_post_store_bridge_values(
                                deep_mba,
                                analysis,
                                deep_dispatcher,
                                time.monotonic()
                                + MAX_FUNCTION_SECONDS,
                            )
                        )
                        deep_values.update(
                            _discover_recursive_fanin_values(
                                deep_mba,
                                analysis,
                                deep_dispatcher,
                                time.monotonic()
                                + MAX_FUNCTION_SECONDS,
                            )
                        )
                        deep_update = (
                            dp_cff_core.resolve_additional_states(
                                analysis, deep_values
                            )
                        )
                        deep_rounds += 1
                        deep_tested += deep_update["tested"]
                        deep_resolved += deep_update["resolved"]
                        dp_cff_core.retry_unresolved_states(
                            analysis
                        )
                        dp_cff_core.resolve_loop_states(
                            analysis
                        )
                        if deep_update["tested"] == 0:
                            break
                finally:
                    REWRITE_LOOP_TRAPS = saved_loop_mode
                    REWRITE_SHARED_SELECTORS = (
                        saved_selector_mode
                    )
                    LOCALIZE_RESIDUAL_DISPATCHER = (
                        saved_localize_mode
                    )
                    VERIFY_AFTER_REWRITE = saved_verify
                    VERBOSE = saved_verbose
        finally:
            ENABLED = was_enabled

    _log(
        "prepared 0x%X: %d/%d states, microcode-values=%d, "
        "enriched=%d/%d, selectors=%d/%d, selector-enriched=%d/%d, "
        "retried=%d/%d, loop-traps=%d, deep=%d:%d/%d, "
        "source=%s, time=%dms"
        % (
            func.start_ea,
            analysis.resolved_count,
            len(analysis.states),
            discovered_values,
            enrichment["resolved"],
            enrichment["tested"],
            selector_shapes,
            selector_values,
            selector_enrichment["resolved"],
            selector_enrichment["tested"],
            retried["resolved"],
            retried["tested"],
            loop_states,
            deep_rounds,
            deep_resolved,
            deep_tested,
            source,
            int((time.monotonic() - started) * 1000),
        )
    )
    return analysis


def dp_cff_default_cache_path():
    input_path = Path(ida_nalt.get_input_file_path())
    return input_path.with_name(input_path.name + ".dp_cff_cache.json")


def dp_cff_save_cache(path=None):
    if path is None:
        path = dp_cff_default_cache_path()
    payload = {
        "version": 5,
        "input_file": ida_nalt.get_input_file_path(),
        "full_ready": sorted(ENGINE.full_ready),
        "functions": [
            dp_cff_core.analysis_to_dict(analysis)
            for function_ea, analysis in sorted(
                ENGINE.analysis_cache.items()
            )
            if not isinstance(analysis, Exception)
        ],
    }
    Path(path).write_text(
        json.dumps(payload, indent=2), encoding="utf-8"
    )
    return Path(path)


def dp_cff_load_cache(path=None):
    if path is None:
        path = dp_cff_default_cache_path()
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    count = 0
    for item in payload.get("functions", []):
        analysis = dp_cff_core.analysis_from_dict(item)
        ENGINE.analysis_cache[analysis.function_ea] = analysis
        count += 1
    if int(payload.get("version", 1)) >= 5:
        ENGINE.full_ready.update(
            int(ea) for ea in payload.get("full_ready", [])
        )
    return count


def dp_cff_preflight(ea=None, save=True):
    """
    Prove that the aggressive pass fully disconnects the dispatcher.

    The check runs on disposable LOCOPT microcode. Only functions that pass
    CFG cleanup and Hex-Rays verification are admitted to full hook mode.
    """
    global ENABLED, REWRITE_LOOP_TRAPS, REWRITE_SHARED_SELECTORS
    global VERIFY_AFTER_REWRITE, VERBOSE

    if ea is None:
        ea = ida_kernwin.get_screen_ea()
    func = ida_funcs.get_func(ea)
    if not func:
        raise RuntimeError("place the cursor inside a function")
    function_ea = int(func.start_ea)
    if function_ea not in ENGINE.analysis_cache:
        dp_cff_prepare(function_ea, enrich=True, deep=False)
    analysis = ENGINE.analysis_cache[function_ea]
    dp_cff_core.populate_state_entry_regs(analysis)
    dp_cff_core.populate_initial_state(analysis)

    saved = (
        ENABLED,
        REWRITE_LOOP_TRAPS,
        REWRITE_SHARED_SELECTORS,
        VERIFY_AFTER_REWRITE,
        VERBOSE,
    )
    ENABLED = False
    REWRITE_LOOP_TRAPS = True
    REWRITE_SHARED_SELECTORS = True
    VERIFY_AFTER_REWRITE = True
    VERBOSE = False
    try:
        mba = _generate_locopt_mba(func)
        dispatcher = _find_dispatcher_block(
            mba, analysis.dispatcher_ea
        )
        if dispatcher is None:
            raise RuntimeError(
                "dispatcher has no matching microblock"
            )
        _calibrate_state_mcode_key(
            mba, analysis, dispatcher
        )
        result = ENGINE.process(
            mba,
            audit_only=False,
            force_full=True,
        )
        initial_state = analysis.initial_state
        initial_resolved = (
            initial_state is not None
            and (
                initial_state in analysis.state_to_ea
                or initial_state in analysis.state_loop_ea
                or initial_state in analysis.state_exit_ea
            )
        )
        passed = bool(
            initial_resolved
            and
            not result.error
            and not result.dispatcher_reachable
            and (
                result.cleanup_applied
                or result.cleanup_deferred
            )
        )
        if passed:
            ENGINE.full_ready.add(function_ea)
        else:
            ENGINE.full_ready.discard(function_ea)
    finally:
        (
            ENABLED,
            REWRITE_LOOP_TRAPS,
            REWRITE_SHARED_SELECTORS,
            VERIFY_AFTER_REWRITE,
            VERBOSE,
        ) = saved

    if save:
        dp_cff_save_cache()
    payload = asdict(result)
    payload["passed"] = passed
    payload["remaining_blocks"] = int(mba.qty)
    return payload


def dp_cff_preflight_batch(
    start_index=0,
    max_functions=0,
    max_elapsed=12.0,
    save=True,
):
    """Validate prepared functions in restartable, time-bounded chunks."""
    entries = sorted(
        function_ea
        for function_ea, analysis in ENGINE.analysis_cache.items()
        if not isinstance(analysis, Exception)
    )
    started = time.monotonic()
    checked = []
    next_index = int(start_index)
    for index in range(int(start_index), len(entries)):
        if max_functions and len(checked) >= int(max_functions):
            break
        if checked and time.monotonic() - started >= float(max_elapsed):
            break
        function_ea = entries[index]
        try:
            result = dp_cff_preflight(function_ea, save=False)
        except Exception as exc:
            result = {
                "function_ea": function_ea,
                "passed": False,
                "error": "%s: %s"
                % (exc.__class__.__name__, str(exc)),
            }
            ENGINE.full_ready.discard(function_ea)
        checked.append(result)
        next_index = index + 1
    if save:
        dp_cff_save_cache()
    return {
        "start_index": int(start_index),
        "next_index": next_index,
        "total": len(entries),
        "checked": len(checked),
        "passed": sum(
            1 for result in checked if result.get("passed")
        ),
        "full_ready": len(ENGINE.full_ready),
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "results": checked,
    }


def dp_cff_prepare_batch(
    min_blocks=24,
    max_functions=0,
    enrich=True,
    save=True,
    start_index=0,
):
    """
    Discover and cache flattened functions across the current IDB.

    The cheap basic-block filter runs first. Full state discovery and
    microcode generation are only attempted for complex candidates.
    """
    global ENABLED

    was_enabled = ENABLED
    ENABLED = False
    started = time.monotonic()
    candidates = 0
    prepared = []
    rejected = 0
    errors = []
    next_index = int(start_index)
    try:
        quantity = ida_funcs.get_func_qty()
        for index in range(int(start_index), quantity):
            next_index = index + 1
            func = ida_funcs.getn_func(index)
            if func is None:
                continue
            blocks = list(
                ida_gdl.FlowChart(
                    func, flags=ida_gdl.FC_PREDS
                )
            )
            if len(blocks) < min_blocks:
                continue
            max_indegree = max(
                (len(list(block.preds())) for block in blocks),
                default=0,
            )
            if max_indegree < MIN_MCODE_DISPATCH_PREDS:
                continue
            candidates += 1
            try:
                analysis = dp_cff_prepare(
                    func.start_ea, enrich=enrich
                )
                prepared.append(analysis.function_ea)
            except Exception as exc:
                rejected += 1
                if len(errors) < 100:
                    errors.append(
                        {
                            "ea": func.start_ea,
                            "error": "%s: %s"
                            % (exc.__class__.__name__, str(exc)),
                        }
                    )
            if max_functions and candidates >= max_functions:
                break
    finally:
        ENABLED = was_enabled

    cache_path = None
    if save:
        cache_path = str(dp_cff_save_cache())
    summary = {
        "functions_total": ida_funcs.get_func_qty(),
        "candidates": candidates,
        "prepared": len(prepared),
        "prepared_eas": prepared,
        "rejected": rejected,
        "errors": errors,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "cache_path": cache_path,
        "next_index": next_index,
        "complete": next_index >= ida_funcs.get_func_qty(),
    }
    _log(
        "batch complete: %d/%d candidates prepared in %.1fs"
        % (
            len(prepared),
            candidates,
            summary["elapsed_ms"] / 1000.0,
        )
    )
    return summary


def dp_cff_last_results():
    return {
        ea: asdict(result) for ea, result in ENGINE.results.items()
    }


def dp_cff_export(path):
    return ENGINE.export_results(path)


class DPCFFPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_HIDE
    comment = "DexProtector CFF optimizer for Hex-Rays"
    help = ""
    wanted_name = "DexProtector CFF optimizer"
    wanted_hotkey = ""

    def init(self):
        try:
            dp_cff_install()
        except Exception as exc:
            _log("initialization failed: %s" % exc)
            return ida_idaapi.PLUGIN_SKIP
        return ida_idaapi.PLUGIN_KEEP

    def term(self):
        dp_cff_uninstall()

    def run(self, arg):
        global ENABLED
        ENABLED = not ENABLED
        _log("enabled=%s" % ENABLED)


def PLUGIN_ENTRY():
    return DPCFFPlugin()


if __name__ == "__main__":
    dp_cff_install()
